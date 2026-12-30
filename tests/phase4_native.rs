//! 阶段 4 原生后端裁决（M1）——三支柱：
//! 1. 结构断言：ELF 头/段/入口逐字段；
//! 2. objdump 独立反汇编：代码区全解码无残片、_start 黄金序列吻合；
//! 3. **迷你 x86-64 模拟器全真执行**：只解码本后端白名单指令形
//!    （与 encode.rs 同构），Q001–Q004 原生输出与 VM 后端逐字节一致；
//!    浮点打印对 fmt_float 大规模差分。
//!
//! 模拟器是测试专用裁判（非语言运行时、非生产资料——只裁决，不出码），
//! 带 20 亿步燃料护栏（阶段 3 事故铁律的延续）。
//!
//! 执行环境（诚实记录；D385 复核改写——旧文「本机无 WSL/Docker/QEMU」已过时）：
//! 本机现有 WSL 发行版 `tansnow`（busybox＋qemu-aarch64-static），真机裁决在
//! `phase4_real`／`phase5_retire`（WSL 缺席即显式跳过）；模拟执行仍是与宿主环境
//! 无关的基础裁决层。

mod common;

use common::{extract_cases, fuzz_gen};
use tansnow::{bytecode, lexer, native, parser, vm};

// ==================== 迷你 x86-64 模拟器（白名单形） ====================

const BASE: u64 = 0x400_000;
const MEM: usize = (8 << 20) + (1 << 28) + (64 << 20); // 映像 + bss + 堆 + 栈（含 S5-6 后 256MB 堆——随 native::HEAP 走）＋ D385 自管栈映射区 64 MiB
/// 入口栈顶（D385：位置不随映射区上移——原 MEM 值；其上是 mmap 区）
const STACK_ZONE: u64 = ((8 << 20) + (1 << 28)) as u64;
const FUEL_MAX: u64 = 2_000_000_000; // 护栏全额（2026-10-25 复工恢复；M3 调试期曾临时 20M）

#[derive(Debug)] // 2026-10-25 评估侧最小修复：恢复工作区可编译（M3 施工中断遗留）
struct EmuErr(String);

/// 虚拟文件句柄（fd 3 起；0/1/2 保留 stdin/stdout/stderr）。
/// D196：pipe 端＝共享缓冲 Rc（data；EOF＝pending 空——惰性子进程模型）。
#[derive(Clone)]
struct VFile {
    path: String,
    pos: usize,
    pipe: Option<(std::rc::Rc<std::cell::RefCell<Vec<u8>>>, bool)>, // bool＝写端
}

/// D196：管道共享缓冲
type PipeEnd = std::rc::Rc<std::cell::RefCell<Vec<u8>>>;

#[derive(Clone)]
struct Emu {
    mem: Vec<u8>,
    r: [u64; 16],
    xmm: [u64; 8],
    rip: u64,
    zf: bool,
    sf: bool,
    of: bool,
    cf: bool,
    pf: bool,
    out1: Vec<u8>,
    out2: Vec<u8>,
    fuel: u64,
    exit: i32,
    /// 进程内虚拟文件系统（安全防注入：被模拟代码的 open/read/write/close
    /// 全落此表——宿主文件系统零接触；测试可预置/收割）
    vfs: std::collections::HashMap<String, Vec<u8>>,
    /// 目录路径集（D177——vfs 平面表分不清空文件与空目录；O_DIRECTORY 打开
    /// 门控/getdents64 fd 校验/删文件 EISDIR 全靠此集；mkdir/rmdir/rename/
    /// unlink 四处维护）
    dirs: std::collections::HashSet<String>,
    /// 符号链接（D180——链接路径 → **存储原文**（相对目标保持相对）；
    /// 与 vfs 平面表分开：链接不是文件，lstat 看自身、stat 跟随）
    links: std::collections::HashMap<String, String>,
    /// D193：只读文件集（faccessat W_OK 假面——chmod 0444 同形；夹具预置）
    ro: std::collections::HashSet<String>,
    /// D193：可执行文件集（faccessat X_OK 真面——chmod +x 同形；夹具预置）
    exe: std::collections::HashSet<String>,
    /// D185：emu cwd（VFS 根相对裸路径；""＝盘根——vpath/join 语义不变量）
    cwd: String,
    files: Vec<Option<VFile>>, // fd-3 → 句柄
    stdin_buf: Vec<u8>,
    stdin_pos: usize,
    /// 之二十一：匿名内存文件（memfd_create）命名计数
    next_memfd: u64,
    argv: Vec<String>,
    /// D179：预置环境（「名=值」形——初始栈 envp 链供 环境变量/环境列）
    env: Vec<String>,
    /// D196：惰性子进程（fork 快照——父 read 阻塞点或 wait4 处跑至完成）
    pending: Vec<(u64, Emu)>,
    /// D196：已跑子进程出口码（pid → WEXITSTATUS 前的码）
    child_codes: std::collections::HashMap<u64, i32>,
    /// D196：fd 0/1/2 的管道重定向（dup2(写端,1)——execve 传给子体）
    stdio_pipe: std::collections::HashMap<u64, PipeEnd>,
    /// D196：子克隆上下文标记（execve＝嵌套执行）
    in_child: bool,
    next_pid: u64,
    /// 排障写监视（前置债 A）：Some((rip_lo, rip_hi)) 时记录 wr8/wr64 命中的 (rip, addr, val)
    trace: Option<(u64, u64)>,
    // S5-7b 写穿专案：地址区间监视（wr 系命中即记 (rip, addr, val)——argc 串 len 场）
    awatch: Option<(u64, u64)>,
    tlog: Vec<(u64, u64, u64)>,
    /// D385：mmap 区游标（自顶向下分配；入口栈之上的 64 MiB 专区）与最近一次映射
    mmap_top: u64,
    mmap_last: Option<(u64, u64)>,
    /// D385：拧到 true 时 mmap 回 −ENOMEM——裁决运行时的回退路径（留在入口栈）
    mmap_fail: bool,
}

fn ld16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn ld64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RSP: usize = 4;
const RDI: usize = 7;
const RSI: usize = 6;
const R10: usize = 10; // D180：newfstatat flags（AT_SYMLINK_NOFOLLOW）
/// D181：模拟器统一文件时间（秒/纳秒）——修改时间 三端对拍的确定性锚
const EMU_MTIME_SEC: i64 = 1_700_000_000;
const EMU_MTIME_NSEC: i64 = 250_000_000;

impl Emu {
    fn new(img: &[u8]) -> Result<Self, EmuErr> {
        if img.len() < 64 || &img[0..4] != b"\x7fELF" {
            return Err(EmuErr("非 ELF".into()));
        }
        let phoff = ld64(img, 0x20) as usize;
        let phnum = ld16(img, 0x38) as usize;
        let entry = ld64(img, 0x18);
        let mut mem = vec![0u8; MEM];
        for i in 0..phnum {
            let p = phoff + i * 56;
            let ptype = ld64(img, p) as u32;
            let off = ld64(img, p + 8);
            let vaddr = ld64(img, p + 16);
            let filesz = ld64(img, p + 32);
            if ptype != 1 {
                continue;
            }
            let dst = (vaddr - BASE) as usize;
            // S5-7：bss 虚拟化（HEAP 1.5GB，memsz 不再受 MEM 约束）——装载只看 filesz
            // （RW 段 filesz=0 恒过）；bss 越界由访问时地址翻译兜底
            if dst + filesz as usize > MEM {
                return Err(EmuErr(format!("段超出模拟内存：vaddr {:#x}", vaddr)));
            }
            mem[dst..dst + filesz as usize]
                .copy_from_slice(&img[off as usize..(off + filesz) as usize]);
        }
        let mut e = Emu {
            mem,
            r: [0; 16],
            xmm: [0; 8],
            rip: entry,
            zf: false,
            sf: false,
            of: false,
            cf: false,
            pf: false,
            out1: vec![],
            out2: vec![],
            fuel: FUEL_MAX,
            exit: 0,
            vfs: Default::default(),
            dirs: Default::default(),
            links: Default::default(),
            ro: Default::default(),
            exe: Default::default(),
            cwd: String::new(),
            files: vec![],
            stdin_buf: vec![],
            stdin_pos: 0,
            next_memfd: 0,
            pending: vec![],
            child_codes: Default::default(),
            stdio_pipe: Default::default(),
            in_child: false,
            next_pid: 0,
            argv: vec!["p.elf".to_string()],
            env: vec![],
            trace: None,
            awatch: None,
            tlog: vec![],
            mmap_top: BASE + MEM as u64,
            mmap_last: None,
            mmap_fail: false,
        };
        e.setup_initial_stack();
        Ok(e)
    }

    fn rd8(&self, a: u64) -> u8 {
        self.chk(a);
        self.mem[(a - BASE) as usize]
    }
    fn wr8(&mut self, a: u64, v: u8) {
        self.chk(a);
        let hot = v == 199 || v == 191;
        if let Some((lo, hi)) = self.trace {
            if (self.rip >= lo && self.rip < hi) || hot {
                self.tlog.push((self.rip, a, v as u64));
            }
        }
        if let Some((lo, hi)) = self.awatch {
            if a >= lo && a < hi {
                self.tlog.push((self.rip, a, v as u64));
            }
        }
        self.mem[(a - BASE) as usize] = v;
    }
    fn rd64(&self, a: u64) -> u64 {
        self.chk(a);
        let at = (a - BASE) as usize;
        u64::from_le_bytes(self.mem[at..at + 8].try_into().unwrap())
    }
    fn wr64(&mut self, a: u64, v: u64) {
        self.chk(a);
        let hot = v == 199 || v == 191;
        if let Some((lo, hi)) = self.trace {
            if (self.rip >= lo && self.rip < hi) || hot {
                self.tlog.push((self.rip, a, v));
            }
        }
        if let Some((lo, hi)) = self.awatch {
            if a >= lo && a < hi {
                self.tlog.push((self.rip, a, v));
            }
        }
        let at = (a - BASE) as usize;
        self.mem[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn wr32(&mut self, a: u64, v: u32) {
        self.chk(a);
        if let Some((lo, hi)) = self.awatch {
            if a >= lo && a < hi {
                self.tlog.push((self.rip, a, v as u64));
            }
        }
        let at = (a - BASE) as usize;
        self.mem[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn rd32(&self, a: u64) -> u32 {
        self.chk(a);
        let at = (a - BASE) as usize;
        u32::from_le_bytes(self.mem[at..at + 4].try_into().unwrap())
    }
    fn chk(&self, a: u64) {
        if a < BASE || a + 8 > BASE + MEM as u64 {
            // rip 现场字节：rip 本身可能已野跳越界——越界时不打印（chk 自身鲁棒性）
            let bytes = if (self.rip - BASE) as usize >= 8 && ((self.rip - BASE) as usize) < MEM {
                let at = (self.rip - BASE) as usize;
                format!(" {:?}", &self.mem[at - 8..at])
            } else {
                " rip 越界（野跳转）".to_string()
            };
            // rbp 链回溯：被调方序言 push rbp; mov rbp,rsp → [rbp]=上帧 rbp、[rbp+8]=返址
            let mut frames = vec![];
            let mut fp = self.r[5]; // rbp
            for _ in 0..8 {
                if fp < BASE || fp + 16 > BASE + MEM as u64 {
                    break;
                }
                let ret = self.rd64(fp + 8);
                frames.push(format!("{:#x}", ret));
                let next = self.rd64(fp);
                if next <= fp {
                    break;
                }
                fp = next;
            }
            panic!(
                "访存越界 addr={:#x} rip={:#x} rsp={:#x} rbp={:#x} rax={:#x} rcx={:#x} rdx={:#x} 现场{} 调用链={:?}（应落映像/bss/堆/栈）",
                a,
                self.rip,
                self.r[RSP],
                self.r[5],
                self.r[0],
                self.r[1],
                self.r[2],
                bytes,
                frames
            );
        }
    }
    fn fetch8(&mut self) -> u8 {
        let v = self.rd8(self.rip);
        self.rip += 1;
        v
    }
    fn fetch32(&mut self) -> u32 {
        let mut v = 0u32;
        for i in 0..4 {
            v |= (self.fetch8() as u32) << (8 * i);
        }
        v
    }
    fn fetch64(&mut self) -> u64 {
        let mut v = 0u64;
        for i in 0..8 {
            v |= (self.fetch8() as u64) << (8 * i);
        }
        v
    }

    fn cond(&self, cc: u8) -> bool {
        match cc {
            0x0 => self.of,
            0x4 => self.zf,
            0x5 => !self.zf,
            0xC => self.of != self.sf,
            0xD => self.of == self.sf,
            0xE => self.zf || self.of != self.sf,
            0xF => !self.zf && self.of == self.sf,
            0x2 => self.cf,
            0x3 => !self.cf,
            0x6 => self.cf || self.zf,
            0x7 => !self.cf && !self.zf,
            0x8 => self.sf,
            0xA => self.pf,
            _ => panic!("未知条件码 {:#x}", cc),
        }
    }

    fn set_flags_log(&mut self, r: u64) {
        self.zf = r == 0;
        self.sf = (r >> 63) & 1 == 1;
        self.cf = false;
        self.of = false;
        self.pf = false;
    }
    fn set_flags_add(&mut self, a: u64, b: u64, cin: u64) -> u64 {
        let r = a.wrapping_add(b).wrapping_add(cin);
        self.cf = r < a || (cin == 1 && r == a);
        self.of = ((!(a ^ b) & (a ^ r)) >> 63) & 1 == 1;
        self.zf = r == 0;
        self.sf = (r >> 63) & 1 == 1;
        self.pf = false;
        r
    }
    fn set_flags_sub(&mut self, a: u64, b: u64) -> u64 {
        let r = a.wrapping_sub(b);
        self.cf = b > a;
        self.of = (((a ^ b) & (a ^ r)) >> 63) & 1 == 1;
        self.zf = r == 0;
        self.sf = (r >> 63) & 1 == 1;
        self.pf = false;
        r
    }

    /// ModRM → (reg 号含 R 位, 地址或 None, rm 号含 B 位)
    fn modrm(&mut self, rex_r: u8, rex_b: u8) -> (u8, Option<u64>, u8) {
        let m = self.fetch8();
        let md = m >> 6;
        let reg = ((m >> 3) & 7) | (rex_r << 3);
        let rml = m & 7;
        let rm = rml | (rex_b << 3);
        let addr = match (md, rml) {
            (0b11, _) => None,
            (_, 0b100) => {
                // SIB（M4a 起：仅无变址形 index=100/scale=0——与 encode.rs 发射面一致）
                let sib = self.fetch8();
                assert_eq!(sib >> 3, 0b0_100, "白名单外：SIB 带变址/非零 scale");
                let base = (sib & 7) | (rex_b << 3);
                assert_ne!(sib & 7, 5, "白名单外：SIB 无基址形态");
                let d: i64 = match md {
                    0b00 => 0,
                    0b01 => self.fetch8() as i8 as i64,
                    _ => self.fetch32() as i32 as i64,
                };
                Some((self.r[base as usize] as i64 + d) as u64)
            }
            (0b00, 0b101) => panic!("白名单外：RIP 相对"),
            (0b00, _) => Some(self.r[rm as usize]),
            (0b01, _) => {
                let d = self.fetch8() as i8 as i64;
                Some((self.r[rm as usize] as i64 + d) as u64)
            }
            (0b10, _) => {
                let d = self.fetch32() as i32 as i64;
                Some((self.r[rm as usize] as i64 + d) as u64)
            }
            _ => unreachable!(),
        };
        (reg, addr, rm)
    }

    fn read_op(&self, addr: Option<u64>, rm: u8, w: bool) -> u64 {
        match addr {
            None if w => self.r[rm as usize],
            None => self.r[rm as usize] & 0xFF,
            Some(a) if w => self.rd64(a),
            Some(a) => self.rd8(a) as u64,
        }
    }
    fn write_op(&mut self, addr: Option<u64>, rm: u8, v: u64, w: bool) {
        match addr {
            None if w => self.r[rm as usize] = v,
            None => self.r[rm as usize] = (self.r[rm as usize] & !0xFF) | (v & 0xFF),
            Some(a) if w => self.wr64(a, v),
            Some(a) => self.wr8(a, v as u8),
        }
    }

    fn push(&mut self, v: u64) {
        self.r[RSP] -= 8;
        self.wr64(self.r[RSP], v);
    }
    fn pop(&mut self) -> u64 {
        let v = self.rd64(self.r[RSP]);
        self.r[RSP] += 8;
        v
    }

    /// 单步。Ok(false) = exit syscall 已至。
    fn step(&mut self) -> Result<bool, EmuErr> {
        if self.fuel == 0 {
            return Err(EmuErr("燃料耗尽（护栏触发）".into()));
        }
        self.fuel -= 1;
        // 前缀（F2/66 可在 REX 前，顺序不拘）→ REX → 操作码
        let mut rex_w = false;
        let mut rex_r = 0;
        let mut rex_b = 0;
        let mut pre_f2 = false;
        let mut pre_66 = false;
        let mut pre_f3 = false;
        let op = loop {
            let b = self.fetch8();
            match b {
                0xF2 => pre_f2 = true,
                0xF3 => pre_f3 = true,
                0x66 => pre_66 = true,
                0x40..=0x4F => {
                    rex_w = b & 8 != 0;
                    rex_r = (b >> 2) & 1;
                    rex_b = b & 1;
                }
                _ => break b,
            }
        };
        match op {
            0xB8..=0xBF if rex_w => {
                let r = (op - 0xB8) | (rex_b << 3);
                let v = self.fetch64();
                self.r[r as usize] = v;
            }
            // mov r32, imm32（B8+r 无 REX.W——零扩展；M5b u32 limb 存取）
            0xB8..=0xBF => {
                let r = (op - 0xB8) | (rex_b << 3);
                let v = self.fetch32() as u64;
                self.r[r as usize] = v;
            }
            0xC7 => {
                let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                if reg != 0 {
                    return Err(EmuErr("白名单外：C7 /x≠0".into()));
                }
                let v = self.fetch32() as i32 as i64 as u64;
                self.write_op(addr, rm, v, true);
            }
            0x89 | 0x88 => {
                let w = op == 0x89;
                let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                let v = self.r[reg as usize];
                if w && rex_w {
                    self.write_op(addr, rm, v, true);
                } else if w {
                    // mov r/m32, r32（无 REX.W——写 4 字节）
                    match addr {
                        None => self.r[rm as usize] = v & 0xFFFF_FFFF,
                        Some(a) => self.wr32(a, v as u32),
                    }
                } else {
                    self.write_op(addr, rm, v, false);
                }
            }
            0x8B | 0x8A => {
                let w = op == 0x8B;
                let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                if w && rex_w {
                    let v = self.read_op(addr, rm, true);
                    self.r[reg as usize] = v;
                } else if w {
                    // mov r32, r/m32（无 REX.W——读 4 字节零扩展）
                    let v = match addr {
                        None => self.r[rm as usize] & 0xFFFF_FFFF,
                        Some(a) => self.rd32(a) as u64,
                    };
                    self.r[reg as usize] = v;
                } else {
                    let v = self.read_op(addr, rm, false);
                    self.r[reg as usize] = (self.r[reg as usize] & !0xFF) | (v & 0xFF);
                }
            }
            0x8D => {
                let (reg, addr, _) = self.modrm(rex_r, rex_b);
                let a = addr.expect("lea 需内存操作数");
                self.r[reg as usize] = a;
            }
            // —— alu rm ← rm op r / adc：01 09 21 29 31 39 11 ——
            0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39 | 0x11 => {
                let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                let a = self.read_op(addr, rm, true);
                let b = self.r[reg as usize];
                let r = match op {
                    0x01 => self.set_flags_add(a, b, 0),
                    0x11 => self.set_flags_add(a, b, self.cf as u64),
                    0x09 | 0x21 | 0x31 => {
                        let r = match op {
                            0x09 => a | b,
                            0x21 => a & b,
                            _ => a ^ b,
                        };
                        self.set_flags_log(r);
                        r
                    }
                    _ => self.set_flags_sub(a, b), // 29/31/39：sub/xor?/cmp —— xor 走上支
                };
                if op != 0x39 {
                    self.write_op(addr, rm, r, true);
                }
            }
            // —— alu r ← r op rm：03 0B 23 2B 33 3B 13 ——
            0x03 | 0x0B | 0x23 | 0x2B | 0x33 | 0x3B | 0x13 => {
                let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                let a = self.r[reg as usize];
                let b = self.read_op(addr, rm, true);
                let r = match op {
                    0x03 => self.set_flags_add(a, b, 0),
                    0x13 => self.set_flags_add(a, b, self.cf as u64),
                    0x0B | 0x23 | 0x33 => {
                        let r = match op {
                            0x0B => a | b,
                            0x23 => a & b,
                            _ => a ^ b,
                        };
                        self.set_flags_log(r);
                        r
                    }
                    _ => self.set_flags_sub(a, b),
                };
                if op != 0x3B {
                    self.r[reg as usize] = r;
                }
            }
            0x83 | 0x81 => {
                let (ext, addr, rm) = self.modrm(rex_r, rex_b);
                let imm = if op == 0x83 {
                    self.fetch8() as i8 as i64 as u64
                } else {
                    self.fetch32() as i32 as i64 as u64
                };
                let a = self.read_op(addr, rm, true);
                let r = match ext {
                    0 => self.set_flags_add(a, imm, 0),
                    2 => self.set_flags_add(a, imm, self.cf as u64),
                    1 | 4 | 6 => {
                        let r = match ext {
                            1 => a | imm,
                            4 => a & imm,
                            _ => a ^ imm,
                        };
                        self.set_flags_log(r);
                        r
                    }
                    5 | 7 => self.set_flags_sub(a, imm),
                    _ => return Err(EmuErr(format!("白名单外：grp1 /{}", ext))),
                };
                if ext != 7 {
                    self.write_op(addr, rm, r, true);
                }
            }
            0x85 => {
                let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                let a = self.read_op(addr, rm, true);
                let r = a & self.r[reg as usize];
                self.set_flags_log(r);
            }
            0xF7 => {
                let (ext, addr, rm) = self.modrm(rex_r, rex_b);
                match ext {
                    0 => {
                        let imm = self.fetch32() as i32 as i64 as u64;
                        let a = self.read_op(addr, rm, true);
                        self.set_flags_log(a & imm);
                    }
                    3 => {
                        let a = self.read_op(addr, rm, true);
                        let r = 0u64.wrapping_sub(a);
                        self.cf = a != 0;
                        self.of = a == (1u64 << 63);
                        self.zf = r == 0;
                        self.sf = (r >> 63) & 1 == 1;
                        self.write_op(addr, rm, r, true);
                    }
                    4 => {
                        // mul：rdx:rax ← rax × rm
                        let a = self.r[RAX];
                        let b = self.read_op(addr, rm, true);
                        let p = (a as u128) * (b as u128);
                        self.r[RAX] = p as u64;
                        self.r[RDX] = (p >> 64) as u64;
                        let hi = (p >> 64) != 0;
                        self.cf = hi;
                        self.of = hi;
                    }
                    6 => {
                        // div：rax ← rdx:rax ÷ rm 的商
                        let d = self.read_op(addr, rm, true);
                        if d == 0 {
                            return Err(EmuErr("除零".into()));
                        }
                        let n = ((self.r[RDX] as u128) << 64) | self.r[RAX] as u128;
                        if n / d as u128 > u64::MAX as u128 {
                            return Err(EmuErr("div 商溢出".into()));
                        }
                        self.r[RAX] = (n / d as u128) as u64;
                        self.r[RDX] = (n % d as u128) as u64;
                    }
                    7 => {
                        // idiv：带符号，商向零截断（除零/MIN÷−1 由 cgen 先护——到即为 bug）
                        let d = self.read_op(addr, rm, true) as i64;
                        if d == 0 {
                            return Err(EmuErr("idiv 除零".into()));
                        }
                        let n = ((self.r[RDX] as i64 as i128) << 64) | self.r[RAX] as i128;
                        if !(i64::MIN as i128..=i64::MAX as i128).contains(&n) {
                            return Err(EmuErr("idiv 商溢出".into()));
                        }
                        let q = n / d as i128;
                        let r = n % d as i128;
                        if !(i64::MIN as i128..=i64::MAX as i128).contains(&q) {
                            return Err(EmuErr("idiv 商溢出".into()));
                        }
                        self.r[RAX] = q as i64 as u64;
                        self.r[RDX] = r as i64 as u64;
                    }
                    _ => return Err(EmuErr(format!("白名单外：F7 /{}", ext))),
                }
            }
            0x0F => {
                let op2 = self.fetch8();
                match op2 {
                    0xAF => {
                        // imul r64, r/m64（低 64 位；截断有损 → OF/CF 置位）——
                        // Intel SDM：CF/OF＝全宽带符号积 ≠ 符号扩展截断积。
                        // 操作数先 as i64 符展再升 i128：零扩展曾使 debug 版
                        // i128 乘积溢出恐慌（−1×−1 即炸）且 OF 对负数失真
                        // （低 64 位恒对——修正批挂账清偿）。
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        let b = self.read_op(addr, rm, true);
                        let a = self.r[reg as usize];
                        let p = (a as i64 as i128) * (b as i64 as i128);
                        let t = p as i64 as u128;
                        self.r[reg as usize] = t as u64;
                        let lossy = t as i128 != p;
                        self.of = lossy;
                        self.cf = lossy;
                    }
                    0x58 | 0x5C | 0x59 | 0x5E if pre_f2 => {
                        // add/sub/mul/div sd xmm, xmm
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        if addr.is_some() {
                            return Err(EmuErr("白名单外：SSE 内存形".into()));
                        }
                        let a = f64::from_bits(self.xmm[reg as usize]);
                        let b = f64::from_bits(self.xmm[rm as usize]);
                        let r = match op2 {
                            0x58 => a + b,
                            0x5C => a - b,
                            0x59 => a * b,
                            _ => a / b,
                        };
                        self.xmm[reg as usize] = r.to_bits();
                    }
                    0x2E if pre_66 => {
                        // ucomisd xmm, xmm（reg 对 rm）
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        if addr.is_some() {
                            return Err(EmuErr("白名单外：SSE 内存形".into()));
                        }
                        let a = f64::from_bits(self.xmm[reg as usize]);
                        let b = f64::from_bits(self.xmm[rm as usize]);
                        if a.is_nan() || b.is_nan() {
                            self.zf = true;
                            self.pf = true;
                            self.cf = true;
                        } else {
                            self.zf = a == b;
                            self.cf = a < b;
                            self.pf = false;
                        }
                    }
                    0x2A if pre_f2 && rex_w => {
                        // cvtsi2sd xmm, r64（就近舍入）
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        if addr.is_some() {
                            return Err(EmuErr("白名单外：SSE 内存形".into()));
                        }
                        let v = self.r[rm as usize] as i64;
                        self.xmm[reg as usize] = (v as f64).to_bits();
                    }
                    0x2C if pre_f2 && rex_w => {
                        // cvttsd2si r64, xmm（向零；域外/NaN → 整数不定值 MIN）
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        if addr.is_some() {
                            return Err(EmuErr("白名单外：SSE 内存形".into()));
                        }
                        let f = f64::from_bits(self.xmm[rm as usize]);
                        let v = if f.is_nan()
                            || f >= 9.223_372_036_854_776e18
                            || f < -9.223_372_036_854_776e18
                        {
                            i64::MIN
                        } else {
                            f as i64
                        };
                        self.r[reg as usize] = v as u64;
                    }
                    0x6E if pre_66 && rex_w => {
                        // movq xmm, r64
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        if addr.is_some() {
                            return Err(EmuErr("白名单外：SSE 内存形".into()));
                        }
                        self.xmm[reg as usize] = self.r[rm as usize];
                    }
                    0x7E if pre_66 && rex_w => {
                        // movq r64, xmm（RM ← REG：r64 取 rm 域含 B 位、xmm 取 reg 域）
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        if addr.is_some() {
                            return Err(EmuErr("白名单外：SSE 内存形".into()));
                        }
                        self.r[rm as usize] = self.xmm[reg as usize];
                    }
                    0xA5 => {
                        // shld rm, r, cl
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        let c = (self.r[RCX] & 63) as u32;
                        if c > 0 {
                            let dst = self.read_op(addr, rm, true);
                            let src = self.r[reg as usize];
                            let r = if c == 64 {
                                src
                            } else {
                                (dst << c) | (src >> (64 - c))
                            };
                            self.write_op(addr, rm, r, true);
                        }
                    }
                    0xAD => {
                        // shrd rm, r, cl（M5b：to_f64 高 64 位窗）
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        let c = (self.r[RCX] & 63) as u32;
                        if c > 0 {
                            let dst = self.read_op(addr, rm, true);
                            let src = self.r[reg as usize];
                            let r = if c == 64 {
                                src
                            } else {
                                (dst >> c) | (src << (64 - c))
                            };
                            self.write_op(addr, rm, r, true);
                        }
                    }
                    0xBD if pre_f3 => {
                        // lzcnt r64, r/m64（F3 REX.W 0F BD /r——M5b bits/规范化；src==0 → 64）
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        let v = match addr {
                            None => self.r[rm as usize],
                            Some(a) => self.rd64(a),
                        };
                        self.r[reg as usize] = v.leading_zeros() as u64;
                    }
                    0xBD => {
                        // bsr r64, r/m64（D290：无 F3——位序＝63−前导零；随后编码器
                        // 的 xor 63 得 lzcnt 结果）。模拟器不模拟 ZF/未定义（源零时
                        // dst 未定义）——本仓调用点恒对非零顶肢计数（norm/bits 已保证）
                        let (reg, addr, rm) = self.modrm(rex_r, rex_b);
                        let v = match addr {
                            None => self.r[rm as usize],
                            Some(a) => self.rd64(a),
                        };
                        self.r[reg as usize] = 63 - v.leading_zeros() as u64;
                    }
                    0x05 => self.syscall()?,
                    0x80..=0x8F => {
                        let rel = self.fetch32() as i32 as i64;
                        if self.cond(op2 & 0xF) {
                            self.rip = (self.rip as i64 + rel) as u64;
                        }
                    }
                    _ => return Err(EmuErr(format!("白名单外：0F {:#x}", op2))),
                }
            }
            0xD3 | 0xC1 => {
                let (ext, addr, rm) = self.modrm(rex_r, rex_b);
                let c = if op == 0xD3 {
                    (self.r[RCX] & 63) as u32
                } else {
                    let v = self.fetch8() as u32;
                    v & 63
                };
                let a = self.read_op(addr, rm, true);
                let r = match ext {
                    4 => {
                        if c > 0 {
                            self.cf = (a >> (64 - c)) & 1 == 1;
                        }
                        a.wrapping_shl(c)
                    }
                    5 => {
                        if c > 0 {
                            self.cf = (a >> (c - 1)) & 1 == 1;
                        }
                        a.wrapping_shr(c)
                    }
                    // sar /7（S5-1 右移 内置——算术右移＝符号填充）
                    7 => {
                        if c > 0 {
                            self.cf = (a >> (c - 1)) & 1 == 1;
                        }
                        (a as i64).wrapping_shr(c) as u64
                    }
                    _ => return Err(EmuErr(format!("白名单外：移位 /{}", ext))),
                };
                self.zf = r == 0;
                self.sf = (r >> 63) & 1 == 1;
                self.write_op(addr, rm, r, true);
            }
            0x99 => {
                // cqo：rdx ← rax 符号扩展（仅 64 位形）
                if !rex_w {
                    return Err(EmuErr("白名单外：cdq（32 位）".into()));
                }
                self.r[RDX] = if (self.r[RAX] >> 63) & 1 == 1 {
                    u64::MAX
                } else {
                    0
                };
            }
            0xE9 => {
                let rel = self.fetch32() as i32 as i64;
                self.rip = (self.rip as i64 + rel) as u64;
            }
            0xE8 => {
                let rel = self.fetch32() as i32 as i64;
                let ret = self.rip;
                self.push(ret);
                self.rip = (self.rip as i64 + rel) as u64;
            }
            0xFF => {
                // call r/m64（/2）——M3：rt_call → 语言函数入口
                let (ext, addr, rm) = self.modrm(rex_r, rex_b);
                if ext != 2 {
                    return Err(EmuErr(format!("白名单外：FF /{}", ext)));
                }
                let target = match addr {
                    None => self.r[rm as usize],
                    Some(a) => self.rd64(a),
                };
                let ret = self.rip;
                self.push(ret);
                self.rip = target;
            }
            0xC3 => {
                self.rip = self.pop();
            }
            0x50..=0x57 => {
                let r = (op - 0x50) | (rex_b << 3);
                let v = self.r[r as usize];
                self.push(v);
            }
            0x58..=0x5F => {
                let r = (op - 0x58) | (rex_b << 3);
                let v = self.pop();
                self.r[r as usize] = v;
            }
            _ => {
                return Err(EmuErr(format!(
                    "白名单外指令 {:#x} @ {:#x}",
                    op,
                    self.rip - 1
                )))
            }
        }
        Ok(true)
    }

    /// 初始栈：argc、argv 指针组、NULL 终结、envp 指针组、NULL（D179——System V
    /// ABI 初始栈序 argc→argv[]→NULL→envp[]→NULL；从栈顶向下铺；字符串再上方）
    fn setup_initial_stack(&mut self) {
        let top = BASE + STACK_ZONE - 256; // 字符串区
        let mut sp = top;
        let mut ptrs = vec![];
        for a in self.argv.clone() {
            let mut b = a.into_bytes();
            b.push(0);
            sp -= b.len() as u64;
            for (i, by) in b.iter().enumerate() {
                self.wr8(sp + i as u64, *by);
            }
            ptrs.push(sp);
        }
        let mut eptrs = vec![];
        for a in self.env.clone() {
            let mut b = a.into_bytes();
            b.push(0);
            sp -= b.len() as u64;
            for (i, by) in b.iter().enumerate() {
                self.wr8(sp + i as u64, *by);
            }
            eptrs.push(sp);
        }
        // D282：envp 指针表从低处向上生长——必须先把「表＋NULL」整段预留再对齐，
        // 否则短环境串（如 DUP=1）时表会盖住字符串（d282 短名探针实测：Envp
        // 槽读到字符串中段，bu_envl 首轮即越界）。字符串在表上方，互不重叠。
        sp -= 8 * (eptrs.len() as u64 + 1);
        sp &= !0xF;
        // 自顶向下铺＝ABI 逆序（低→高：argc｜argv[]｜NULL｜envp[]｜NULL——
        // D179 首版曾把 envp 组插在 argv 组与 argc 之间，方向反了）
        for (i, p) in eptrs.iter().enumerate() {
            self.wr64(sp + 8 * i as u64, *p);
        }
        self.wr64(sp + 8 * eptrs.len() as u64, 0); // envp[] NULL 终结（D179——最高）
        sp -= 8; // argv[] NULL 终结
        sp -= 8 * ptrs.len() as u64;
        for (i, p) in ptrs.iter().enumerate() {
            self.wr64(sp + 8 * i as u64, *p);
        }
        sp -= 8; // argc（最低＝[rsp]）
        self.wr64(sp, ptrs.len() as u64);
        self.r[RSP] = sp;
    }

    /// D185：cwd 感知取键——相对路径按 emu cwd join＋词法归一（join_norm 复用
    /// ——绝对名 base=[] 自回根；剥前导斜杠：POSIX 多斜杠折叠，"" cwd 时绝对名
    /// 与裸名同键，既有裸名围栏零扰动）
    fn vcwd(&self, p: String) -> String {
        Self::join_norm(&self.cwd, &p)
    }

    /// D180：词法归一（. 与 ..）——相对链接目标按「链接所在目录」解释
    fn join_norm(base: &str, target: &str) -> String {
        let mut v: Vec<&str> = if target.starts_with('/') {
            vec![]
        } else {
            base.split('/').filter(|s| !s.is_empty()).collect()
        };
        for seg in target.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    v.pop();
                }
                s => v.push(s),
            }
        }
        v.join("/")
    }

    /// D180：跟随符号链接到最终路径（40 跳防环——Linux ELOOP 同量级）；
    /// 断链/环 → None（调用方按 ENOENT/ELOOP 处理）。只解析最终组件链——
    /// 夹具够用；中间组件为链接的形态留给真机（emu 是围栏，不是第二实现）。
    fn link_resolve(&self, path: &str) -> Option<String> {
        let mut cur = path.trim_start_matches('/').to_string();
        for _ in 0..40 {
            match self.links.get(&cur) {
                None => return Some(cur),
                Some(t) => {
                    let parent = cur.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                    cur = Emu::join_norm(parent, t);
                }
            }
        }
        None
    }

    fn read_cstr(&self, mut a: u64) -> Result<String, EmuErr> {
        let mut b = vec![];
        loop {
            let c = self.rd8(a);
            if c == 0 {
                break;
            }
            b.push(c);
            a += 1;
            if b.len() > 4096 {
                return Err(EmuErr("路径超长".into()));
            }
        }
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    fn syscall(&mut self) -> Result<(), EmuErr> {
        match self.r[RAX] {
            1 => {
                let fd = self.r[RDI];
                let buf = self.r[RSI];
                let len = self.r[RDX] as usize;
                if len > (1 << 20) || buf < BASE || buf + len as u64 > BASE + MEM as u64 {
                    return Err(EmuErr(format!(
                        "write 参数异常：fd={} buf={:#x} len={}",
                        fd, buf, len
                    )));
                }
                let data: Vec<u8> = (0..len).map(|i| self.rd8(buf + i as u64)).collect();
                match fd {
                    1 if self.stdio_pipe.contains_key(&1) => {
                        // D196：子体 fd1＝管道写端（dup2 传递）——写共享缓冲
                        let pb = self.stdio_pipe.get(&1).unwrap().clone();
                        pb.borrow_mut().extend_from_slice(&data);
                    }
                    1 => self.out1.extend_from_slice(&data),
                    2 => self.out2.extend_from_slice(&data),
                    fd3 if fd3 >= 3 => {
                        let i = fd3 as usize - 3;
                        match self.files.get_mut(i) {
                            Some(Some(f)) => {
                                let path = f.path.clone();
                                let pos = f.pos;
                                let v = self.vfs.entry(path).or_default();
                                if v.len() < pos + len {
                                    v.resize(pos + len, 0);
                                }
                                v[pos..pos + len].copy_from_slice(&data);
                                f.pos += len;
                            }
                            _ => return Err(EmuErr(format!("write 未知 fd {}", fd))),
                        }
                    }
                    _ => return Err(EmuErr(format!("write 未知 fd {}", fd))),
                }
                self.r[RAX] = len as u64;
            }
            0 => {
                // read(fd, buf, len)：fd0=预置 stdin；fd≥3=虚拟文件
                let fd = self.r[RDI];
                let buf = self.r[RSI];
                let len = self.r[RDX] as usize;
                if len > (1 << 20) || buf < BASE || buf + len as u64 > BASE + MEM as u64 {
                    return Err(EmuErr(format!(
                        "read 参数异常：fd={} buf={:#x} len={}",
                        fd, buf, len
                    )));
                }
                let data: Vec<u8> = if fd == 0 {
                    let n = len.min(self.stdin_buf.len().saturating_sub(self.stdin_pos));
                    let d = self.stdin_buf[self.stdin_pos..self.stdin_pos + n].to_vec();
                    self.stdin_pos += n;
                    d
                } else if fd >= 3 {
                    // D196：管道读端＝惰性子进程——空且有 pending → 逐个跑至完成
                    let pb: Option<PipeEnd> =
                        match self.files.get(fd as usize - 3) {
                            Some(Some(f)) => match &f.pipe {
                                Some((pb, false)) => Some(pb.clone()),
                                _ => None,
                            },
                            _ => None,
                        };
                    if let Some(pb) = pb {
                        if pb.borrow().is_empty() && !self.pending.is_empty() {
                            let pend = std::mem::take(&mut self.pending);
                            for (pid, c) in pend {
                                let code = self.run_child(pid, c);
                                self.child_codes.insert(pid, code);
                            }
                        }
                        let mut b = pb.borrow_mut();
                        let n = len.min(b.len());
                        let d = b.drain(..n).collect::<Vec<u8>>();
                        d
                    } else {
                        match self.files.get_mut(fd as usize - 3) {
                            Some(Some(f)) => {
                                let bytes = self.vfs.get(&f.path).cloned().unwrap_or_default();
                                let n = len.min(bytes.len().saturating_sub(f.pos));
                                let d = bytes[f.pos..f.pos + n].to_vec();
                                f.pos += n;
                                d
                            }
                            _ => return Err(EmuErr(format!("read 未知 fd {}", fd))),
                        }
                    }
                } else {
                    return Err(EmuErr(format!("read 未知 fd {}", fd)));
                };
                for (i, by) in data.iter().enumerate() {
                    self.wr8(buf + i as u64, *by);
                }
                self.r[RAX] = data.len() as u64;
            }
            2 => {
                // open(path, flags, mode)：O_CREAT=0x40、O_TRUNC=0x200、
                // O_DIRECTORY=0x10000（D177——非目录 ENOTDIR，列目录门控）
                // D180：跟随符号链接（open 是目标视角；断链 → ENOENT/按 O_CREAT 建目标）
                let raw = self.vcwd(self.read_cstr(self.r[RDI])?);
                let path = self.link_resolve(&raw).unwrap_or(raw);
                let flags = self.r[RSI];
                // D201：目录也算存在（O_DIRECTORY 打开目录 fd——运行 预检面）；
                // 曾只看 vfs——目录打开一律 ENOENT，dirfd 预检死路
                let exists =
                    self.vfs.contains_key(&path) || self.dirs.contains(&path);
                if !exists && flags & 0x40 == 0 {
                    self.r[RAX] = (-2i64) as u64; // ENOENT
                    return Ok(());
                }
                if flags & 0x10000 != 0 && !self.dirs.contains(&path) {
                    self.r[RAX] = (-20i64) as u64; // ENOTDIR
                    return Ok(());
                }
                if !exists || flags & 0x200 != 0 {
                    self.vfs.insert(path.clone(), vec![]);
                }
                let idx = self
                    .files
                    .iter()
                    .position(|f| f.is_none())
                    .unwrap_or(self.files.len());
                if idx == self.files.len() {
                    self.files.push(Some(VFile {
                        path: path.clone(),
                        pos: 0,
                        pipe: None,
                    }));
                } else {
                    self.files[idx] = Some(VFile {
                        path: path.clone(),
                        pos: 0,
                        pipe: None,
                    });
                }
                self.r[RAX] = (3 + idx) as u64;
            }
            // D196：pipe(22)——共享缓冲两 fd（读端/写端）
            22 => {
                let base = self.r[RDI];
                let pb: PipeEnd = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
                let rf = VFile { path: String::new(), pos: 0, pipe: Some((pb.clone(), false)) };
                let wf = VFile { path: String::new(), pos: 0, pipe: Some((pb.clone(), true)) };
                self.files.push(Some(rf));
                self.files.push(Some(wf));
                let fd_r = (self.files.len() - 2 + 3) as u32;
                let fd_w = (self.files.len() - 1 + 3) as u32;
                self.wr32(base, fd_r);
                self.wr32(base + 4, fd_w);
                self.r[RAX] = 0;
            }
            // D213：pipe2(293)——pipe(22) 同构＋flags（O_CLOEXEC 从宽：emu
            // 空=EOF 模型下 CLOEXEC 随克隆消亡自然成立，无需踪）
            293 => {
                let base = self.r[RDI];
                let pb: PipeEnd = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
                let rf = VFile { path: String::new(), pos: 0, pipe: Some((pb.clone(), false)) };
                let wf = VFile { path: String::new(), pos: 0, pipe: Some((pb.clone(), true)) };
                self.files.push(Some(rf));
                self.files.push(Some(wf));
                let fd_r = (self.files.len() - 2 + 3) as u32;
                let fd_w = (self.files.len() - 1 + 3) as u32;
                self.wr32(base, fd_r);
                self.wr32(base + 4, fd_w);
                self.r[RAX] = 0;
            }
            // D196：fork(57)——克隆快照（rax=0）入 pending；父得假 pid
            // （EOF＝pending 空——单管道惰性模型对确定性运行臂与真内核并发等价）
            57 => {
                let mut c = self.clone();
                c.r[RAX] = 0;
                self.next_pid += 1;
                let pid = 4000 + self.next_pid;
                self.pending.push((pid, c));
                self.r[RAX] = pid;
            }
            // D196：dup2(33)——管道写端→1（子体 stdout 重定向）；之二十一扩展
            // 常规文件/memfd→0（子体 stdin 喂料：把该文件 pos 起余量装入 stdin_buf）
            33 => {
                let src = self.r[RDI] as usize;
                let dst = self.r[RSI] as usize;
                if src >= 3 && dst == 1 {
                    match self.files.get(src - 3) {
                        Some(Some(f)) => match &f.pipe {
                            Some((pb, true)) => {
                                self.stdio_pipe.insert(1, pb.clone());
                                self.r[RAX] = 1;
                            }
                            _ => self.r[RAX] = (-9i64) as u64,
                        },
                        _ => self.r[RAX] = (-9i64) as u64,
                    }
                } else if src >= 3 && dst == 0 {
                    let info = match self.files.get(src - 3) {
                        Some(Some(f)) if f.pipe.is_none() => Some((f.path.clone(), f.pos)),
                        _ => None,
                    };
                    match info {
                        Some((path, pos)) => {
                            let data = self.vfs.get(&path).cloned().unwrap_or_default();
                            let p = pos.min(data.len());
                            self.stdin_buf = data[p..].to_vec();
                            self.stdin_pos = 0;
                            self.r[RAX] = 0;
                        }
                        None => self.r[RAX] = (-9i64) as u64,
                    }
                } else {
                    self.r[RAX] = (-9i64) as u64; // EBADF
                }
            }
            // 之二十一：lseek(8)——fd>=3 常规/memfd 改游标（SEEK_SET/CUR/END）
            8 => {
                let fd = self.r[RDI];
                let off = self.r[RSI] as i64;
                let whence = self.r[RDX];
                if fd >= 3 {
                    let idx = fd as usize - 3;
                    let len = self
                        .files
                        .get(idx)
                        .and_then(|x| x.as_ref())
                        .and_then(|f| self.vfs.get(&f.path).map(|v| v.len()));
                    match len {
                        Some(len) => {
                            let cur = self.files[idx].as_ref().unwrap().pos as i64;
                            let np = match whence {
                                0 => off,
                                1 => cur + off,
                                2 => len as i64 + off,
                                _ => -1,
                            };
                            if np < 0 {
                                self.r[RAX] = (-22i64) as u64;
                            } else {
                                let npos = np as usize;
                                self.files[idx].as_mut().unwrap().pos = npos;
                                self.r[RAX] = npos as u64;
                            }
                        }
                        None => self.r[RAX] = (-9i64) as u64,
                    }
                } else {
                    self.r[RAX] = (-29i64) as u64; // ESPIPE
                }
            }
            // 之二十一：memfd_create(319)——匿名内存文件（合成 vfs 键 @memfd:N）
            319 => {
                let _name = self.read_cstr(self.r[RDI])?;
                self.next_memfd += 1;
                let path = format!("@memfd:{}", self.next_memfd);
                self.vfs.insert(path.clone(), Vec::new());
                let idx = self
                    .files
                    .iter()
                    .position(|f| f.is_none())
                    .unwrap_or(self.files.len());
                let vf = VFile { path, pos: 0, pipe: None };
                if idx == self.files.len() {
                    self.files.push(Some(vf));
                } else {
                    self.files[idx] = Some(vf);
                }
                self.r[RAX] = (3 + idx) as u64;
            }
            // D196：execve(59)——子上下文＝嵌套执行（vfs 供图＋fd 表/stdio 传递）；
            // 失败 ENOENT → rax=-2（子续行 _exit(127)——真内核同形）
            59 => {
                let path = self.vcwd(self.read_cstr(self.r[RDI])?);
                if !self.in_child {
                    // D213：主上下文 execve＝出口（第 70 对）——替换当前进程：
                    // 目标跑毕其 exit 即本进程 exit（POSIX「成功无返回」——
                    // emu 等价形＝嵌套跑毕即终止）
                    match self.vfs.get(&path).cloned() {
                        None => {
                            self.r[RAX] = (-2i64) as u64;
                        }
                        Some(img) => {
                            let mut argv: Vec<String> = vec![];
                            let mut a = self.r[RSI];
                            loop {
                                let p = self.rd64(a);
                                if p == 0 {
                                    break;
                                }
                                argv.push(self.read_cstr(p)?);
                                a += 8;
                            }
                            let mut env: Vec<String> = vec![];
                            let mut ep = self.r[RDX];
                            loop {
                                let q = self.rd64(ep);
                                if q == 0 {
                                    break;
                                }
                                env.push(self.read_cstr(q)?);
                                ep += 8;
                            }
                            let mut n = Emu::new(&img)?;
                            n.argv = argv;
                            n.env = env;
                            n.files = self.files.clone();
                            n.stdio_pipe = self.stdio_pipe.clone();
                            n.cwd = self.cwd.clone();
                            // 之二十一：stdin 继承（父余量交嵌套子——fork/exec 同律）
                            let spos = self.stdin_pos.min(self.stdin_buf.len());
                            n.stdin_buf = self.stdin_buf[spos..].to_vec();
                            n.stdin_pos = 0;
                            n.setup_initial_stack();
                            let _ = n.run();
                            self.out1.extend_from_slice(&n.out1);
                            self.out2.extend_from_slice(&n.out2);
                            self.exit = n.exit; // 出口即替换——子 exit 即本进程 exit
                            return Err(EmuErr("__exit__".into()));
                        }
                    }
                } else {
                    match self.vfs.get(&path).cloned() {
                        None => {
                            self.r[RAX] = (-2i64) as u64;
                        }
                        Some(img) => {
                            // argv 块：NULL 结尾指针链（子内存）
                            let mut argv: Vec<String> = vec![];
                            let mut a = self.r[RSI];
                            loop {
                                let p = self.rd64(a);
                                if p == 0 {
                                    break;
                                }
                                argv.push(self.read_cstr(p)?);
                                a += 8;
                            }
                            // D200：子环境＝execve 的 envp 实参（曾用 self.env
                            // 快照——setenv 后子进程看不到新变量，假绿）；逐指针
                            // 读到 NULL，与真内核同源。
                            let mut env: Vec<String> = vec![];
                            let mut ep = self.r[RDX];
                            loop {
                                let q = self.rd64(ep);
                                if q == 0 {
                                    break;
                                }
                                env.push(self.read_cstr(q)?);
                                ep += 8;
                            }
                            let mut n = Emu::new(&img)?;
                            n.argv = argv;
                            n.env = env;
                            n.files = self.files.clone();
                            n.stdio_pipe = self.stdio_pipe.clone();
                            n.cwd = self.cwd.clone();
                            let spos = self.stdin_pos.min(self.stdin_buf.len());
                            n.stdin_buf = self.stdin_buf[spos..].to_vec();
                            n.stdin_pos = 0;
                            n.setup_initial_stack();
                            let _ = n.run();
                            // D196 立法：stdin/stderr 继承——子体 stderr 并入父缓冲
                            self.out2.extend_from_slice(&n.out2);
                            self.exit = n.exit; // 子体出口码——execve 即替换
                            return Err(EmuErr("__exit__".into())); // 子克隆终止
                        }
                    }
                }
            }
            // D196：wait4(61)——惰性子进程跑至完成→WEXITSTATUS 形 status
            61 => {
                let pid = self.r[RDI];
                if !self.child_codes.contains_key(&pid) {
                    if let Some(pos) = self.pending.iter().position(|(p, _)| *p == pid) {
                        let (p, c) = self.pending.remove(pos);
                        let code = self.run_child(p, c);
                        self.child_codes.insert(p, code);
                    }
                }
                let code = self.child_codes.get(&pid).cloned().unwrap_or(0);
                self.wr32(self.r[RSI], (code as u32) << 8);
                self.r[RAX] = 0;
            }
            3 => {
                // close(fd)
                let fd = self.r[RDI];
                if fd >= 3 {
                    if let Some(f) = self.files.get_mut(fd as usize - 3) {
                        *f = None;
                    }
                }
                self.r[RAX] = 0;
            }
            5 => {
                // fstat(fd, buf)：仅回 st_size@48（原生读文件只用它）
                let fd = self.r[RDI];
                let buf = self.r[RSI];
                if buf < BASE || buf + 152 > BASE + MEM as u64 {
                    return Err(EmuErr(format!("fstat 参数异常：buf={:#x}", buf)));
                }
                let size: u64 = if fd >= 3 {
                    match self.files.get(fd as usize - 3) {
                        Some(Some(f)) => self.vfs.get(&f.path).map(|v| v.len() as u64).unwrap_or(0),
                        _ => return Err(EmuErr(format!("fstat 未知 fd {}", fd))),
                    }
                } else {
                    0
                };
                self.wr64(buf, 0);
                self.wr64(buf + 48, size);
                self.r[RAX] = 0;
            }
            60 => {
                self.exit = self.r[RDI] as i32;
                return Err(EmuErr("__exit__".into())); // 哨兵错误——run 捕获
            }
            // D175 文件系统面：删文件(unlink=87)/建目录(mkdir=83)/删目录(rmdir=84)/
            // 改名(rename=82)——虚拟 FS 直操作（errno 形：-2 ENOENT/-17 EEXIST/-39 ENOTEMPTY）
            87 => {
                let path = self.vcwd(self.read_cstr(self.r[RDI])?);
                if self.links.remove(&path).is_some() {
                    // D180：unlink 删的是链接本身（POSIX——不碰目标）
                    self.r[RAX] = 0;
                } else if self.dirs.contains(&path) {
                    self.r[RAX] = (-21i64) as u64; // EISDIR（unlink 不收目录）
                } else if self.vfs.remove(&path).is_none() {
                    self.r[RAX] = (-2i64) as u64; // ENOENT
                } else {
                    self.r[RAX] = 0;
                }
            }
            83 => {
                let path = self.vcwd(self.read_cstr(self.r[RDI])?);
                if self.vfs.contains_key(&path) {
                    self.r[RAX] = (-17i64) as u64; // EEXIST
                } else {
                    self.vfs.insert(path.clone(), vec![]);
                    self.dirs.insert(path);
                    self.r[RAX] = 0;
                }
            }
            84 => {
                let path = self.vcwd(self.read_cstr(self.r[RDI])?);
                let occupied = self.vfs.keys().any(|k| k != &path && k.starts_with(&(path.clone() + "/")));
                if !self.vfs.contains_key(&path) {
                    self.r[RAX] = (-2i64) as u64; // ENOENT
                } else if occupied {
                    self.r[RAX] = (-39i64) as u64; // ENOTEMPTY
                } else {
                    self.vfs.remove(&path);
                    self.dirs.remove(&path);
                    self.r[RAX] = 0;
                }
            }
            82 => {
                let old = self.vcwd(self.read_cstr(self.r[RDI])?);
                let new = self.vcwd(self.read_cstr(self.r[RSI])?);
                match self.vfs.remove(&old) {
                    Some(data) => {
                        self.vfs.insert(new.clone(), data);
                        if self.dirs.remove(&old) {
                            self.dirs.insert(new);
                        }
                        self.r[RAX] = 0;
                    }
                    None => {
                        self.r[RAX] = (-2i64) as u64; // ENOENT
                    }
                }
            }
            // D179：getcwd(79)——仿真 cwd 恒「/」（盘根；内核表复核 2026-11-11：
            // unistd_64.h #79）。返回值＝路径＋NUL 总长（内核 d_path 串带终结）；
            // 臂侧自扫 NUL 定长，不依赖返回值语义（真机探针双验）。ERANGE 形同内核。
            79 => {
                let buf = self.r[RDI];
                let size = self.r[RSI];
                // D185：cwd 活反映——"/"＋emu cwd（"" 时恒 "/" 盘根，既有围栏零扰动）
                let mut cwd: Vec<u8> = b"/".to_vec();
                cwd.extend_from_slice(self.cwd.as_bytes());
                cwd.push(0);
                if (size as usize) < cwd.len() {
                    self.r[RAX] = (-34i64) as u64; // ERANGE
                    return Ok(());
                }
                for (i, by) in cwd.iter().enumerate() {
                    self.wr8(buf + i as u64, *by);
                }
                self.r[RAX] = cwd.len() as u64;
            }
            // D185：chdir(80)——内核表 syscall_64.tbl 复核 2026-11-12（79 getcwd
            // 邻域互证）。相对路径按 emu cwd join（vcwd）；目录判定经 dirs 集：
            // 不存在 -2 ENOENT／是文件 -20 ENOTDIR（内核同形）；成功改 cwd 返 0。
            80 => {
                // D188 回审：空路径须 ENOENT（POSIX chdir("")＝ENOENT；宿主
                // set_current_dir("") 与真内核同判）。曾直接 join 后判「根 "" 恒
                // 目录」，改目录(【】) 在 emu 静默成功——三端分裂。
                let raw = self.read_cstr(self.r[RDI])?;
                if raw.is_empty() {
                    self.r[RAX] = (-2i64) as u64; // ENOENT
                    return Ok(());
                }
                let path = self.vcwd(raw);
                if path.is_empty() || self.dirs.contains(&path) {
                    // 根（""）恒目录——chdir("..") 回根（内核 "/" 同形）
                    self.cwd = path;
                    self.r[RAX] = 0;
                } else if self.vfs.contains_key(&path) || self.links.contains_key(&path) {
                    self.r[RAX] = (-20i64) as u64; // ENOTDIR
                } else {
                    self.r[RAX] = (-2i64) as u64; // ENOENT
                }
            }
            // D177 文件系统面二：getdents64(217)——目录直接子项按 fd 游标批量填
            // linux_dirent64（d_ino 8／d_off 8／d_reclen 2／d_type 1／d_name）；
            // ./.. 照内核返回（臂侧滤——真内核行为）；d_type 恒 0（DT_UNKNOWN
            // ——臂不消费；man page：应用必须处理 UNKNOWN）；批序排序只为本
            // handler 自身决定论（内置侧再排——序任意）。fd 游标＝VFile.pos
            // （目录 fd 复用文件偏移槽——内核同形：目录读取位置即 fd 私有态）
            217 => {
                let fd = self.r[RDI];
                let buf = self.r[RSI];
                let count = self.r[RDX] as usize;
                let (path, start) = match self.files.get_mut(fd as usize - 3) {
                    Some(Some(f)) => (f.path.clone(), f.pos),
                    _ => return Err(EmuErr(format!("getdents64 未知 fd {}", fd))),
                };
                if !self.dirs.contains(&path) {
                    self.r[RAX] = (-20i64) as u64; // ENOTDIR——getdents 只收目录 fd
                    return Ok(());
                }
                let mut names: Vec<String> = vec![".".into(), "..".into()];
                let prefix = path + "/";
                let mut kids: Vec<String> = self
                    .vfs
                    .keys()
                    .filter(|k| {
                        k.len() > prefix.len()
                            && k.starts_with(&prefix)
                            && !k[prefix.len()..].contains('/')
                    })
                    .cloned()
                    .collect();
                // D180：链接也是目录项（不在 vfs 表——树遍历必须看得见）
                kids.extend(
                    self.links
                        .keys()
                        .filter(|k| {
                            k.len() > prefix.len()
                                && k.starts_with(&prefix)
                                && !k[prefix.len()..].contains('/')
                        })
                        .cloned(),
                );
                kids.sort();
                kids.dedup();
                names.extend(kids.iter().map(|k| k[prefix.len()..].to_string()));
                let mut off = 0usize;
                let mut served = 0usize;
                for name in names.iter().skip(start) {
                    let reclen = (19 + name.len() + 1).div_ceil(8) * 8;
                    if off + reclen > count {
                        break;
                    }
                    let base = buf + off as u64;
                    self.wr64(base, 1); // d_ino
                    self.wr64(base + 8, (off + 1) as u64); // d_off
                    self.wr8(base + 16, (reclen & 0xFF) as u8); // d_reclen u16
                    self.wr8(base + 17, ((reclen >> 8) & 0xFF) as u8);
                    self.wr8(base + 18, 0); // d_type = DT_UNKNOWN
                    for (i, b) in name.bytes().enumerate() {
                        self.wr8(base + 19 + i as u64, b);
                    }
                    self.wr8(base + 19 + name.len() as u64, 0);
                    off += reclen;
                    served += 1;
                }
                if let Some(Some(f)) = self.files.get_mut(fd as usize - 3) {
                    f.pos = start + served;
                }
                self.r[RAX] = off as u64; // 0＝目录末尾（内核同形）
            }
            // faccessat(269)：AT_FDCWD/mode 判定（跟随链——虚拟 FS 无链，
            // 断链 ENOENT 同形；臂侧统一「非 0 → 假」。257＝openat——曾误记，
            // 真机配方探针判在恒假当场拦截）。
            // D193：mode 位判定（R_OK=4/W_OK=2/X_OK=1；0＝F_OK 纯存在——判在
            // 同判）。建模＝常规文件 0644；ro 集→0444（W_OK 假——chmod 0444
            // 同形）；exe 集→0755（X_OK 真——chmod +x 同形）；目录/根 0755——
            // 三问皆真（Tcl「all directories executable」同判）；R_OK 恒真
            // （模拟器不建模不可读面——Windows 宿主同域）。
            269 => {
                // D201：dirfd 相对解析——AT_FDCWD(-100) 以 cwd；目录 fd（open
                // O_DIRECTORY 产物）以该目录为基（与内核 dirfd+faccessat 同形；
                // 运行 预检与子 chdir+execve 同一条解析路径）
                let raw = self.read_cstr(self.r[RSI])?;
                let dirfd = self.r[RDI] as i64;
                let path = if dirfd == -100 {
                    self.vcwd(raw)
                } else {
                    match self.files.get((dirfd as usize).wrapping_sub(3)) {
                        Some(Some(f)) if self.dirs.contains(&f.path) => {
                            Self::join_norm(&f.path, &raw)
                        }
                        _ => {
                            self.r[RAX] = (-9i64) as u64; // EBADF——目录 fd 才可基
                            return Ok(());
                        }
                    }
                };
                let mode = self.r[RDX];
                // D180：faccessat 跟随链（断链 → ENOENT——判在 与 是链接 互补）
                // D189：目录也是存在（dirs 集）＋根恒存在——曾只看 vfs，判在(目录)
                // 在夹具里假阴（实路径 的逐段存在性检查因此走不通）
                let hit = self
                    .link_resolve(&path)
                    .map(|t| t.is_empty() || self.dirs.contains(&t) || self.vfs.contains_key(&t))
                    .unwrap_or(false);
                if !hit {
                    self.r[RAX] = (-2i64) as u64; // ENOENT
                } else {
                    let is_dir = path.is_empty() || self.dirs.contains(&path);
                    // faccessat 语义：任一请求位被拒即错（POSIX——「掩码与位」判）
                    let mut ok = true;
                    if !is_dir {
                        if mode & 2 != 0 && self.ro.contains(&path) {
                            ok = false; // W_OK：只读集（0444）
                        }
                        if mode & 1 != 0 && !self.exe.contains(&path) {
                            ok = false; // X_OK：可执行集外皆假（0644）
                        }
                        // R_OK（mode & 4）：恒真（无不可读建模面）
                    }
                    self.r[RAX] = if ok { 0 } else { (-13i64) as u64 }; // EACCES
                }
            }
            // newfstatat(262)：AT_FDCWD/statbuf；flags=0 跟随链、0x100 不跟随（D180）。
            // st_mode@24（S_IFDIR=0o040000/S_IFREG=0o100000/S_IFLNK=0o120000，
            // dirs/links 集定型，余项按文件）＋st_size@48（链接＝存储目标长度）
            262 => {
                let path = self.vcwd(self.read_cstr(self.r[RSI])?);
                let buf = self.r[RDX];
                if buf < BASE || buf + 144 > BASE + MEM as u64 {
                    return Err(EmuErr(format!("newfstatat 参数异常：buf={:#x}", buf)));
                }
                let nofollow = self.r[R10] & 0x100 != 0;
                let target = if nofollow {
                    path
                } else {
                    match self.link_resolve(&path) {
                        Some(t) => t,
                        None => {
                            self.r[RAX] = (-40i64) as u64; // ELOOP
                            return Ok(());
                        }
                    }
                };
                let (mode, size) = if let Some(t) = self.links.get(&target) {
                    (0o120777u64, t.len() as u64)
                } else if self.dirs.contains(&target) {
                    // D189：只登记在 dirs 集的目录也可见（夹具常只插 dirs——
                    // 建目录 会同时插 vfs 空文件；曾按 vfs 缺失回 ENOENT，是目录 假阴）
                    (0o040755u64, 0u64)
                } else {
                    match self.vfs.get(&target) {
                        None => {
                            self.r[RAX] = (-2i64) as u64; // ENOENT
                            return Ok(());
                        }
                        Some(data) => (
                            // D193：ro 集→0444（chmod 同形）；exe 集→0755
                            if self.ro.contains(&target) {
                                0o100444
                            } else if self.exe.contains(&target) {
                                0o100755
                            } else {
                                0o100644
                            },
                            data.len() as u64,
                        ),
                    }
                };
                self.wr64(buf + 24, mode); // st_mode(+24)＋st_uid(+28)=0
                self.wr64(buf + 48, size); // st_size(+48)
                // D181：st_mtim.tv_sec@88 / tv_nsec@96（统一锚，供 修改时间 对拍）
                self.wr64(buf + 88, EMU_MTIME_SEC as u64);
                self.wr64(buf + 96, EMU_MTIME_NSEC as u64);
                self.r[RAX] = 0;
            }
            // readlink(89)：链接路径 → buf 写**存储原文**（不补 NUL；按 cap 截断，
            // 返回写入字节数——截断由调用方以 ret==cap 判）
            89 => {
                let path = self.vcwd(self.read_cstr(self.r[RDI])?);
                let buf = self.r[RSI];
                let cap = self.r[RDX] as usize;
                if buf < BASE || buf + cap as u64 > BASE + MEM as u64 {
                    return Err(EmuErr(format!("readlink 参数异常：buf={:#x}", buf)));
                }
                let target = self.links.get(&path).cloned();
                match target {
                    Some(t) => {
                        let bytes = t.as_bytes();
                        let n = bytes.len().min(cap);
                        for (i, b) in bytes[..n].iter().enumerate() {
                            self.wr8(buf + i as u64, *b);
                        }
                        self.r[RAX] = n as u64;
                    }
                    None => {
                        self.r[RAX] = if self.vfs.contains_key(&path) {
                            (-22i64) as u64 // EINVAL：不是链接
                        } else {
                            (-2i64) as u64 // ENOENT
                        };
                    }
                }
            }
            // clock_gettime(clk_id, *timespec)——M4b 时钟（真实时钟；裁决只看类型不打具体值）
            228 => {
                let clk = self.r[RDI];
                let tp = self.r[RSI];
                if clk != 0 || tp < BASE || tp + 16 > BASE + MEM as u64 {
                    return Err(EmuErr(format!(
                        "clock_gettime 参数异常：clk={} tp={:#x}",
                        clk, tp
                    )));
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                self.wr64(tp, now.as_secs());
                self.wr64(tp + 8, now.subsec_nanos() as u64);
                self.r[RAX] = 0;
            }
            // mmap(9)——D385 运行时自管栈：rt_stk_init 在入口栈映射自用栈。
            // 只认匿名映射（addr=0、fd=−1、offset=0、长度整页）；从入口栈之上的
            // 专区自顶向下分配，越出专区即报错。
            9 => {
                let len = self.r[RSI];
                if self.mmap_fail {
                    self.r[RAX] = (-12i64) as u64; // ENOMEM
                    return Ok(());
                }
                let fd = self.r[8] as i64;
                let flags = self.r[10];
                if self.r[RDI] != 0 || fd != -1 || self.r[9] != 0 || flags & 0x20 == 0
                    || len == 0 || !len.is_multiple_of(4096)
                {
                    return Err(EmuErr(format!(
                        "mmap 参数异常：addr={:#x} len={} flags={:#x} fd={} off={}",
                        self.r[RDI], len, flags, fd, self.r[9]
                    )));
                }
                match self
                    .mmap_top
                    .checked_sub(len)
                    .filter(|b| *b >= BASE + STACK_ZONE)
                {
                    Some(b) => {
                        self.mmap_top = b;
                        self.mmap_last = Some((b, len));
                        self.r[RAX] = b;
                    }
                    None => {
                        return Err(EmuErr(format!(
                            "mmap 越出专区：len={} 游标={:#x}",
                            len, self.mmap_top
                        )));
                    }
                }
            }
            n => return Err(EmuErr(format!("白名单外 syscall {}", n))),
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), String> {
        loop {
            match self.step() {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(EmuErr(msg)) if msg == "__exit__" => return Ok(()),
                Err(EmuErr(msg)) => return Err(msg),
            }
        }
    }

    /// D196：子克隆跑至完成（惰性——父 read/wait4 触发；出码经 child_codes）
    fn run_child(&mut self, pid: u64, mut c: Emu) -> i32 {
        c.in_child = true;
        c.fuel = FUEL_MAX;
        loop {
            match c.step() {
                Ok(true) => {}
                Ok(false) => break,
                Err(EmuErr(msg)) if msg == "__exit__" => break,
                Err(_) => {
                    c.exit = 127;
                    break;
                }
            }
        }
        let code = c.exit;
        let _ = pid;
        code
    }
}

// ==================== 测试辅助 ====================

fn compile_src(src: &str) -> native::NativeOut {
    compile_src_at(src, None)
}

/// D223：路径版编译——`Some(p)` 时词法走 `lex_in`（D199 同目录环物化 `库` 导入）。
fn compile_src_at(src: &str, path: Option<&str>) -> native::NativeOut {
    let lexed = match path {
        Some(p) => lexer::lex_in(src, p).unwrap_or_else(|d| panic!("词法: {}", d)),
        None => lexer::lex(src).unwrap_or_else(|d| panic!("词法: {}", d)),
    };
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap_or_else(|d| panic!("语法: {}", d));
    let fp = bytecode::compile(&stmts);
    native::compile_native(&fp).unwrap_or_else(|d| panic!("原生编译: {}", d))
}

/// D115：按行取 VM 输出——保留行数信息。`join("\n")` 会把「输出一个空行」
/// 与「无输出」压成同一个空串，空行程序的对拍因此恒真（盲区）。
fn vm_lines(src: &str) -> Vec<String> {
    let lexed = lexer::lex(src).unwrap();
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
    let fp = bytecode::compile(&stmts);
    let mut out = vec![];
    vm::run(&fp, &mut out).unwrap_or_else(|d| panic!("VM: {}", d));
    out
}

fn vm_output(src: &str) -> Vec<u8> {
    vm_lines(src).join("\n").into_bytes()
}

/// D101：树端输出（三端对拍用——树是手册基准，不能只让 native↔VM 自证）
fn tree_lines(src: &str) -> Vec<String> {
    let src = src.to_string();
    tansnow::interp::with_big_stack(move || {
        let lexed = lexer::lex(&src).unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let mut it = tansnow::interp::Interp::new();
        it.run(&stmts).unwrap_or_else(|d| panic!("树: {}", d));
        it.out
    })
}

fn tree_output(src: &str) -> Vec<u8> {
    tree_lines(src).join("\n").into_bytes()
}

fn run_emu(img: &[u8]) -> (Vec<u8>, Vec<u8>, i32) {
    let mut e = Emu::new(img).unwrap_or_else(|e| panic!("映像装载失败：{}", e.0));
    let r = e.run();
    if r.is_err() {
        eprintln!(
            "EMU FAIL {:?} rip={:#x} rsp={:#x} rbp={:#x}",
            r, e.rip, e.r[RSP], e.r[4]
        );
    }
    assert!(r.is_ok(), "模拟执行失败：{:?}（rip={:#x}）", r, e.rip);
    (e.out1.clone(), e.out2.clone(), e.exit)
}

#[test]
fn toml_table_definitions_native() {
    let (src, want) = common::toml_table_program();
    let n = compile_src(&src);
    assert!(!n.img.is_empty());
    let (out, err, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
    assert_eq!(out, format!("{}\n", want.join("\n")).into_bytes());
}

#[test]
fn audit4_bugfix_native() {
    let (src, want) = common::audit4_program();
    let n = compile_src(&src);
    assert!(!n.img.is_empty());
    let (out, err, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
    assert_eq!(out, format!("{}\n", want.join("\n")).into_bytes());
}

// ==================== 支柱 1：结构断言 ====================

#[test]
fn elf_structure() {
    let n = compile_src("文本：【你好，世界】");
    let b = &n.img;
    assert_eq!(&b[0..4], b"\x7fELF");
    assert_eq!(b[4], 2, "ELFCLASS64");
    assert_eq!(b[5], 1, "小端");
    assert_eq!(ld16(b, 0x10), 2, "ET_EXEC");
    assert_eq!(ld16(b, 0x12), 62, "EM_X86_64");
    assert_eq!(ld64(b, 0x18), 0x400000 + 176, "入口 = _start");
    assert_eq!(ld64(b, 0x20), 64, "phoff");
    assert_eq!(ld16(b, 0x38), 2, "两枚段头");
    // RX：全文件
    assert_eq!(ld64(b, 0x40) as u32, 1, "PT_LOAD");
    assert_eq!((ld64(b, 0x44) & 0xFFFFFFFF), 5, "R|X");
    assert_eq!(ld64(b, 0x48), 0, "offset 0");
    assert_eq!(ld64(b, 0x50), 0x400000, "vaddr");
    assert_eq!(ld64(b, 0x60), b.len() as u64, "RX filesz=全长");
    assert_eq!(ld64(b, 0x68), b.len() as u64, "RX memsz=全长");
    // RW：纯 bss（0 全局 → memsz = 120(十五槽：Bump/Depth/CurInfo/TrySp/ErrPtr/ErrLen/Argc/Argv/Seed，
    // D064 起＋CurLine，D107 起＋ErrCode，D179 起＋Envp，D202 起＋HotPtr/HotEnd，D291 起＋StackLimit)
    // + 尝试栈 1024×40 + 堆）
    let p2 = 64 + 56;
    assert_eq!((ld64(b, p2) & 0xFFFFFFFF), 1, "PT_LOAD #2");
    assert_eq!((ld64(b, p2 + 4) & 0xFFFFFFFF), 6, "R|W");
    assert_eq!(ld64(b, p2 + 32), 0, "filesz=0（纯 bss）");
    assert_eq!(
        ld64(b, p2 + 40),
        128 + native::runtime::TRY_CAP * native::runtime::TRY_REC as u64 + native::HEAP,
        "memsz = 十六槽 + 尝试栈 + 堆"
    );
    // Q002 的全局表随 nglobals 增长
    let n2 = compile_src("名 名字 = 【小语】\n文本：名字");
    let p2 = 64 + 56;
    assert_eq!(
        ld64(&n2.img, p2 + 40),
        16 + 128 + native::runtime::TRY_CAP * native::runtime::TRY_REC as u64 + native::HEAP,
        "memsz 含全局表（十六槽）"
    );
}

// ==================== 支柱 2：objdump 独立裁决 ====================

fn disasm_code(n: &native::NativeOut) -> Vec<String> {
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    // 唯一文件名（进程号＋序号）：套件并行执行时三个调用点曾共用固定 code.bin——
    // 互踩竞态让 objdump 读到半截文件得空输出（m3_objdump_indirect_call 偶发
    // 「实得尾 10 条：[]」），全量跑二度复现后定影。prog.elf 是无人读的调试
    // 残留，固定名无害。
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tag = format!(
        "{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("build")
        .join("m1");
    std::fs::create_dir_all(&dir).unwrap();
    let code_path = dir.join(format!("code_{}.bin", tag));
    std::fs::write(&code_path, &n.img[176..(176 + n.code_len as usize)]).unwrap();
    std::fs::write(dir.join("prog.elf"), &n.img).unwrap();
    let out = Command::new("objdump")
        .arg("-D")
        .arg("-b")
        .arg("binary")
        .arg("-m")
        .arg("i386:x86-64")
        .arg("--adjust-vma=0x4000b0")
        .arg(&code_path)
        .output()
        .expect("本机应有 objdump（MSYS2）");
    let _ = std::fs::remove_file(&code_path);
    assert!(
        out.status.success(),
        "objdump: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut bad = 0usize;
    let mut sample = String::new();
    let insns: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        // 三列齐全（地址/字节/助记符）才算指令行——长指令的续行（纯字节无助记符）丢弃；
        // 外审修复：`(bad)` 是 objdump 的非法字节判词（3 列齐全、末列非空），不得冒充指令
        .filter_map(|l| {
            let cols: Vec<&str> = l.split('\t').collect();
            if cols.len() < 3 {
                return None;
            }
            let mn = cols[cols.len() - 1].trim();
            if mn.is_empty() {
                return None;
            }
            if mn.starts_with("(bad)") {
                bad += 1;
                if sample.is_empty() {
                    sample = l.to_string();
                }
                return None;
            }
            Some(mn.to_string())
        })
        .collect();
    assert_eq!(
        bad, 0,
        "objdump 检出 {bad} 条 (bad) 残片（编码器出了白名单外的形；首例：{sample}）"
    );
    insns
}

/// 全代码区必须被 objdump 无缝解码（残片 = 编码器出了白名单外的形）。
/// 程序覆盖 M2 全部新形：SSE 四则/比较、cqo+idiv、jo 溢出、jp NaN 分流、跳转族与 LoopStep。
#[test]
fn objdump_decodes_all_code() {
    let n = compile_src(concat!(
        "名 名字 = 【小语】\n",
        "文本：【{名字}，早上好！】\n",
        "文本：3.14\n",
        "名 x = 10\n",
        "x += 5\n",
        "文本：x * 2 - 3\n",
        "文本：-7 // 2\n",
        "文本：-7 % 2\n",
        "文本：0.1 + 0.2 * 3\n",
        "文本：7 / 2 // 0.5\n",
        "文本：x > 3\n",
        "文本：2 == 2.0\n",
        "循环 i 从 1 到 3 {\n",
        "  如果 i % 2 == 0 {\n",
        "    继续\n",
        "  }\n",
        "  文本：【{i}×{x}={i*x}】\n",
        "}\n",
        "当 x > 0 {\n",
        "  x -= 7\n",
        "}",
    ));
    let insns = disasm_code(&n);
    assert!(
        insns.len() > 100,
        "代码应含百级指令（浮点运行时），实得 {}",
        insns.len()
    );
}

/// _start 黄金序列：argc/argv/envp 捕获、bump、切自管栈、call main、call rt_exit0；
/// rt_stk_init 本体 180 条（D385 运行时自管栈；2026-12-18 栈帽严格整串 +3 条；与 cgen.tsnow 发stk初始化 逐指令
/// 同序——逐字节背书另由产码孪生承担，这里钉结构：条数、三处 ret、有序关键指令）
#[test]
fn objdump_golden_start() {
    let n = compile_src("文本：【你好，世界】");
    let insns = disasm_code(&n);
    assert!(insns.len() >= 8, "_start 至少 8 条指令（M3 起含帧信息初始化）");
    assert!(insns[0].starts_with("movabs $0x4"), "首条装载 Argc 槽：{}", insns[0]);
    assert_eq!(insns[1], "mov    (%rsp),%rcx", "argc 读自入口栈");
    assert!(insns[2].starts_with("mov    %rcx,(%rax)"), "{}", insns[2]);
    assert!(insns[3].starts_with("movabs $0x4"), "第四条装载 Argv 槽：{}", insns[3]);
    assert!(insns[4].contains("0x8(%rsp)"), "argv 数组基址＝rsp+8：{}", insns[4]);
    assert!(insns[6].starts_with("movabs $0x4"), "第七条装载 Envp 槽：{}", insns[6]);
    // mov r,imm64 在 objdump 显示为 movabs；bump 初始化仍在帧信息之前
    let bi = insns
        .iter()
        .position(|i| i.starts_with("add    %rcx,("))
        .expect("bump 初始化应在");
    assert!(insns[bi - 1].starts_with("movabs $0x4"), "bump 槽地址：{}", insns[bi - 1]);
    assert!(insns[bi + 1].starts_with("movabs $0x4"), "M3 帧深槽地址：{}", insns[bi + 1]);
    // _start 尾部：rbp 清零 → 入口 rsp 入参 → call rt_stk_init → call main → call rt_exit0
    // （切栈在 argc/argv/envp 捕获之后——那三者读的是入口栈）
    assert_eq!(insns[22], "xor    %rbp,%rbp", "D212：rbp 清零在切栈之前");
    assert_eq!(insns[23], "mov    %rsp,%rdi", "入口 rsp 入参");
    assert!(insns[24].starts_with("call"), "call rt_stk_init：{}", insns[24]);
    assert!(
        insns[25].starts_with("call") && insns[26].starts_with("call"),
        "call main／call rt_exit0"
    );
    // rt_stk_init 本体：恰 114 条、三处 ret（数字解析子程序／切栈回程／回退），其后即 rt_write
    let body = &insns[27..207];
    assert_eq!(body[0], "push   %rbp", "helper 首条：{}", body[0]);
    assert_eq!(body.iter().filter(|i| **i == "ret").count(), 3, "helper 三处 ret");
    assert!(
        insns[207].starts_with("test   %rdx,%rdx"),
        "helper 之后应是 rt_write：{}",
        insns[207]
    );
    // 有序关键指令：帧 → 环境扫描 → 档位夹取 → mmap → 切栈 → 回退
    let want = [
        "sub    $0x30,%rsp",
        "mov    %rdi,-0x20(%rbp)",
        "mov    (%rcx),%dl",
        "cmp    $0x54,%rdx",
        "mov    0x8(%rcx),%dl",
        "cmp    $0x44,%rdx",
        "cmp    $0x53,%rdx",
        "mov    0xd(%rcx),%dl",
        "cmp    $0x3d,%rdx",
        "mov    $0x7d0,%rcx",              // 帧档缺省 2000
        "cmp    $0x1000000,%rcx",          // 帧档上限 2^24
        "mov    $0x400000,%rcx",           // 栈档缺省 4 MiB
        "movabs $0x100000000,%rdx",        // 栈档上限 4 GiB
        "add    $0x400fff,%rcx",           // 预留 4 MiB＋页对齐
        "and    $0xfffffffffffff000,%rcx",
        "mov    $0x4022,%r10",             // MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE
        "mov    $0xffffffffffffffff,%r8",
        "mov    $0x9,%rax",
        "syscall",
        "and    $0xfffffffffffffff0,%rax", // 新栈顶对 16
        "lea    -0x8(%rcx),%rsp",          // 切栈回程
        "sub    $0x400000,%rax",           // 回退：D291 原界
        "pop    %rbp",
    ];
    let mut at = 0;
    for w in want {
        let p = body[at..]
            .iter()
            .position(|i| i.starts_with(w))
            .unwrap_or_else(|| panic!("helper 缺「{w}」（自第 {at} 条起）"));
        at += p + 1;
    }
}

// ==================== 支柱 3：模拟执行 ====================

/// M1 验收：Q001–Q004 原生输出 == VM 输出 == 题集意向，逐字节
#[test]
fn q001_q004_native_green() {
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| ["Q001", "Q002", "Q003", "Q004"].contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 4, "题集应含 Q001–Q004");
    for c in &cases {
        let n = compile_src(&c.program);
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "{}：退出码应为 0", c.id);
        assert!(
            out2.is_empty(),
            "{}：不应有诊断输出，实得 {:?}",
            c.id,
            String::from_utf8_lossy(&out2)
        );
        // VM 基线同走路径沙箱（Q080 写/Q081 读同径自洽——repo 根零污染）
        let want_vm = vm_output(&common::sandbox_io(
            &c.program,
            "native",
            &["梦.txt", "梦.bin", "梦2.bin", "梦3.bin"],
        ));
        let want_vm_nl: Vec<u8> = if want_vm.is_empty() {
            vec![]
        } else {
            let mut v = want_vm.clone();
            v.push(b'\n');
            v
        };
        assert_eq!(out1, want_vm_nl, "{}：原生输出 != VM 输出", c.id);
        // VM 输出行接 \n 后应恰为 意向（题集意向无末换行）
        if !want_vm.is_empty() {
            assert_eq!(
                String::from_utf8_lossy(&out1[..out1.len() - 1]),
                c.expected,
                "{}：原生 != 意向",
                c.id
            );
        }
    }
}

/// 浮点差分：模拟执行的 rt_print_flt 输出 == fmt_float（机器码 vs 孪生 vs 宿主三方一致）
#[allow(clippy::approx_constant)]
#[test]
fn float_differential() {
    let mut vals: Vec<f64> = vec![
        3.14,
        -3.14,
        1e6,
        42.0,
        -7.0,
        0.1,
        0.2,
        0.30000000000000004,
        2.5,
        1.5,
        2.675,
        0.5,
        1e-7,
        1e-10,
        1.23e-15,
        123.456,
        99999.99999,
        1e15 - 1.0,
        123456789.123456,
        3.14159265358979,
        2.220446049250313e-16,
        1e-20,
        1e-26,
        810553441865041.3,
        1152921504606846976.0,
        1e15,
        1e16,
        0.0,
        -0.0,
        1.0,
        -1.0,
        9.2e18,
        6.7e18,
        0.000001,
        100.0001,
        7.0,
        -0.00025,
        1e-9,
    ];
    // 随机补充（确定性 LCG；域外滤除后继续取数直至收满——通过率约 7%）
    let mut s = 0x243F_6A88_85A3_08D3u64;
    let mut taken = 0usize;
    while taken < 250 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let f = f64::from_bits(s);
        if !f.is_finite() || f.abs() >= 9.2e18 || (f != 0.0 && f.abs() < 1e-25) {
            continue;
        }
        vals.push(f);
        taken += 1;
    }
    let mut checked = 0;
    for f in vals {
        let lit = format!("{}", f); // 最短形字面量，往返同位形
        let src = format!("文本：{}", lit);
        let n = compile_src(&src);
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "{}：退出码", lit);
        assert!(
            out2.is_empty(),
            "{}：诊断 {:?}",
            lit,
            String::from_utf8_lossy(&out2)
        );
        let want = format!(
            "{}\n",
            tansnow::value::fmt_float(lit.parse::<f64>().unwrap())
        );
        let want_bytes = want.as_bytes();
        assert_eq!(
            String::from_utf8_lossy(&out1),
            String::from_utf8_lossy(want_bytes),
            "f={}（lit={}）原生 != fmt_float",
            f,
            lit
        );
        checked += 1;
    }
    assert!(checked > 200, "差分样本应超 200，实得 {}", checked);
}

/// M8 收官：浮点打印域外诊断随 BigObj 通道退役——旧域外点（1e-28，k>142）
/// 转为全域回归哨兵（native == VM 逐字；全域化后不存在「浮点过小」形态）
#[test]
fn float_domain_diagnostic() {
    native_matches_vm("文本：1e-28");
    native_matches_vm("文本：1e-142"); // k 界邻域（142 恰域内）
    native_matches_vm("文本：2.2250738585072014e-308"); // 最小正规
}

/// 未定义变量：原生诊断 + 非零退出（VM 同错——双后端一致错误形态）
#[test]
fn undef_global_diagnostic() {
    let n = compile_src("文本：没定义过");
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 127);
    assert!(out1.is_empty());
    assert!(String::from_utf8_lossy(&out2).contains("未定义的变量"));
}

// ==================== M2：整数与控制流（章 0–2 除 Q016/Q017） ====================

/// 原生输出 == VM 输出（逐字节，VM 行接 \n）
fn native_matches_vm(src: &str) {
    eprintln!("NVM: {}", src.replace('\n', " [LF] "));
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(
        code,
        0,
        "「{}」退出码（out2={:?}）",
        src,
        String::from_utf8_lossy(&out2)
    );
    assert!(
        out2.is_empty(),
        "「{}」诊断 {:?}",
        src,
        String::from_utf8_lossy(&out2)
    );
    // D103：三端对拍（曾只比 native↔VM，树端默认参数 caller 作用域等分裂漏网）
    // D115：改按行比较——join 后空行与无输出同形，`文本：大写(【】)` 曾因此
    // 树/VM 恒真、原生误报（原生 "\n" vs 基准 ""）。
    let vml = vm_lines(src);
    assert_eq!(tree_lines(src), vml, "「{}」树 != VM", src);
    let mut want_nl: Vec<u8> = vml.join("\n").into_bytes();
    if !vml.is_empty() {
        want_nl.push(b'\n');
    }
    assert_eq!(out1, want_nl, "「{}」原生 != VM", src);
}

/// 走 rt_die：退出 127 + 诊断与 VM **逐字**（含行号/调用栈），关键词子串仅作附加
/// 语义类别断言（D292：曾仅 contains——行号/前后缀错也可绿）。
fn native_diag(src: &str, needle: &str) {
    native_diag_full(src, needle);
}

/// D064：原生诊断 == VM 诊断（剥既定前缀后**逐字**，含「（第 N 行）」尾）
/// —— 曾：原生无行号，测试剥「（第 N 行）」比对（假绿面），本围栏堵死该缝。
fn native_diag_line(src: &str) {
    native_diag_full(src, "")
}

/// D212：由 VM trace 组重建调用栈块（diag::render 词汇逐字同源）——原生 die
/// stderr 的块面独立期望（围栏期望独立纪律——期望自数据面推导，不抄实现）。
fn trace_block_of(trace: &[(String, usize)]) -> String {
    if trace.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n调用栈（内→外）：");
    for (i, (name, tl)) in trace.iter().enumerate() {
        if i == 16 {
            out.push_str(&format!("\n  …（共 {} 帧）", trace.len()));
            break;
        }
        out.push_str(&format!("\n  于 {} 第 {} 行", name, tl));
    }
    out
}

/// D182：诊断断言补「逐字含行号」一层——曾 134 处 `native_diag` 只做**关键词子串**
/// （行号错、文案漂移全绿），仅 29 处走逐字比对；原生诊断面与 VM 同形是 D064
/// 成文契约，故此处直接复用逐字比对（关键词子串降为附加断言——钉语义类别）。
fn native_diag_full(src: &str, needle: &str) {
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    let lexed = lexer::lex(src).expect("词法");
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).expect("语法");
    let fp = bytecode::compile(&stmts);
    let mut vout = vec![];
    let d = vm::run(&fp, &mut vout).expect_err("VM 应报错");
    assert_eq!(code, 127, "「{}」应走 rt_die", src);
    assert_eq!(
        out1,
        vout.join("\n").into_bytes(),
        "「{}」stdout != VM",
        src
    );
    let got = String::from_utf8_lossy(&out2);
    let got = got.trim_end();
    let got = got.strip_prefix("原生运行时：").unwrap_or(got);
    let want = d.to_string();
    let want = want.trim_start_matches("运行时错误：");
    // D212：stderr＝头行＋调用栈块——头行比 VM Display 逐字；块按 d.trace
    // 独立重建逐字比（原生走链 trace 与 VM 帧 trace 的 twin 钉）
    let (head, block) = match got.find("\n调用栈（内→外）：") {
        Some(i) => (&got[..i], Some(&got[i..])),
        None => (got, None),
    };
    assert_eq!(head, want, "「{}」原生诊断面 != VM（文案或行号）", src);
    assert_eq!(
        block,
        Some(trace_block_of(&d.trace).as_str()),
        "「{}」原生调用栈块 != VM trace（帧名/行序/cap）",
        src
    );
    if !needle.is_empty() {
        assert!(
            String::from_utf8_lossy(&out2).contains(needle),
            "「{}」诊断应含「{}」，实得 {:?}",
            src,
            needle,
            String::from_utf8_lossy(&out2)
        );
    }
}

/// D064 原生行号：错误所在语句的物理行必须与 VM 逐字相同
#[test]
fn native_line_numbers_match_vm() {
    // 裸错误：第 1 行
    native_diag_line("文本：1 / 0");
    // 第 3 行（前两行正常执行）
    native_diag_line("名 a = 1\n名 b = 2\n文本：a / 0");
    // 函数体内：报失败操作所在行（第 2 行），不是调用行（第 4 行）
    native_diag_line("函数 f() {\n  结果 1 / 0\n}\n文本：f()");
    // 循环体内：第 3 行
    native_diag_line("循环 i 从 1 到 3 {\n  如果 i == 2 {\n    文本：[1][9]\n  }\n}");
    // 未捕获 错：：第 2 行
    native_diag_line("名 x = 1\n错：【炸】");
    // 参数过多 / 缺少参数：行号随调用语句（VM 曾恒第 0 行）
    native_diag_line("函数 f(a) { 结果 a }\n文本：f(1, 2)");
    native_diag_line("函数 f(a, b) { 结果 a }\n文本：f(1)");
    // 接住路径：消息必须**不带**行号（行号只在硬死路径追加）
    native_matches_vm("尝试 { 文本：1 / 0 } 接住 (e) { 文本：e }\n文本：【后继】");
}

/// M2 验收：章 0–2 共 19 题（Q016 需函数 M3、Q017 需内置 M4）原生 == VM == 意向
#[test]
fn m2_nineteen_problems_green() {
    const IDS: [&str; 19] = [
        "Q001", "Q002", "Q003", "Q004", "Q005", "Q010", "Q011", "Q012", "Q013", "Q014", "Q015",
        "Q018", "Q020", "Q021", "Q022", "Q023", "Q024", "Q025", "Q026",
    ];
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| IDS.contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 19, "题集应含 M2 的 19 题");
    for c in &cases {
        let n = compile_src(&c.program);
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "{}：退出码", c.id);
        assert!(
            out2.is_empty(),
            "{}：不应有诊断，实得 {:?}",
            c.id,
            String::from_utf8_lossy(&out2)
        );
        let want_vm = vm_output(&common::sandbox_io(
            &c.program,
            "native",
            &["梦.txt", "梦.bin", "梦2.bin", "梦3.bin"],
        ));
        let want_vm_nl: Vec<u8> = if want_vm.is_empty() {
            vec![]
        } else {
            let mut v = want_vm.clone();
            v.push(b'\n');
            v
        };
        assert_eq!(out1, want_vm_nl, "{}：原生输出 != VM 输出", c.id);
        if !want_vm.is_empty() {
            assert_eq!(
                String::from_utf8_lossy(&out1[..out1.len() - 1]),
                c.expected,
                "{}：原生 != 意向",
                c.id
            );
        }
    }
}

/// 整数边角：Guido 恒等式（// 向下取整、% 符号随除数）、大数、结合律
#[test]
fn m2_int_edges() {
    native_matches_vm("文本：-7//2\n文本：-7%2\n文本：7//-2\n文本：7%-2\n文本：-7/2");
    native_matches_vm("文本：1000000007 * 3 - 7");
    native_matches_vm("文本：9007199254740993 + 1");
    native_matches_vm("文本：2 - 3 - 4");
    native_matches_vm("文本：0 - 5");
    native_matches_vm("文本：-9223372036854775807 - 1"); // 负界内
}

/// 浮点算术：真除、混合、floor 整除（// 的浮点形）
#[test]
fn m2_float_arith() {
    native_matches_vm("文本：7/2\n文本：7.0/2\n文本：6/2\n文本：0.1 + 0.2");
    native_matches_vm("文本：2.5 * 4\n文本：1.5 - 0.25\n文本：10 / 4");
    native_matches_vm("文本：7.5 // 2\n文本：-7.5 // 2\n文本：0.5 // 0.25");
    native_matches_vm("文本：2 * 3.5\n文本：3.5 * 2\n文本：1 + 0.5");
}

/// 比较与布尔：打印形态、混合精确判等、文字相等、真假相等、链式
#[test]
fn m2_cmp_bool() {
    native_matches_vm("文本：3 > 2\n文本：2 == 2\n文本：1 >= 5");
    native_matches_vm("文本：1 < 1.5\n文本：2 == 2.0\n文本：3 != 3.5");
    // D101：整浮精确判等与 cmp_i64_float 同源，下界含 −2^63——六算子与 // 表征同判
    native_matches_vm(
        "名 m = 0 - 9223372036854775807 - 1\n\
         文本：m == -9223372036854775808.0\n\
         文本：m != -9223372036854775808.0\n\
         文本：m < -9223372036854775808.0\n\
         文本：m <= -9223372036854775808.0\n\
         文本：m > -9223372036854775808.0\n\
         文本：m >= -9223372036854775808.0\n\
         文本：(m // 1) == -9223372036854775808.0",
    );
    native_matches_vm("文本：【abc】 == 【abc】\n文本：【ab】 == 【ac】\n文本：【abc】 != 【abd】");
    native_matches_vm(
        "名 t = true
名 f = false
文本：t == f
文本：t != f
文本：非 t",
    );
    native_matches_vm("文本：1 == true\n文本：0 == false"); // 跨类恒不等
    native_matches_vm("文本：1 < 2 < 3\n文本：3 > 2 > 1"); // 链式比较
    native_matches_vm("如果 true 且 false { 文本：【甲】 } 否则 { 文本：【乙】 }");
}

/// 模板槽 stringify：整数/浮点/真假/文字四类槽值
#[test]
fn m2_buildstr_slots() {
    native_matches_vm("文本：【{1}+{2}={1+2}】");
    native_matches_vm("文本：【pi≈{3.14}】");
    native_matches_vm("文本：【{0.1 + 0.2}】");
    native_matches_vm("文本：【{1 > 0}】");
    native_matches_vm("名 s = 【嘿】\n文本：【{s}!】");
}

/// FuseBin：复合赋值（数与文字、全局与局部）
#[test]
fn m2_fusebin() {
    native_matches_vm("名 s = 【ab】\ns += 【cd】\n文本：s");
    native_matches_vm("名 n = 10\nn += 5\nn *= 2\nn -= 1\n文本：n");
    native_matches_vm("名 行 = 【】\n循环 i 从 1 到 3 {\n  行 += 【a】\n}\n文本：行");
    native_matches_vm("名 i = 3\n当 i > 0 {\n  文本：i\n  i -= 1\n}");
}

/// 循环变体：浮点界限、嵌套、当循环
#[test]
fn m2_loop_variants() {
    // 审计修复翻转：FLT 界曾「VM/原生接受」（与 interp 的「循环的起止必须是整数」
    // 三后端分歧，此处误钉）——RangeChk 后三后端同 die，且无副作用泄漏
    native_diag("循环 i 从 1 到 2.5 {\n  文本：i\n}", "循环的起止必须是整数");
    native_matches_vm("循环 i 从 3 到 1 {\n  文本：i\n}"); // 空循环（首查即出）
    native_matches_vm("循环 i 从 1 到 2 {\n  循环 j 从 1 到 i {\n    文本：j\n  }\n}");
}

// ==================== M3：函数与闭包（章 3 + 章 4 除 Q042——其需容器归 M4） ====================

/// M3 验收：Q016 + 第 3 章 7 题 + 第 4 章 4 题（Q042 需数组/内置归 M4）原生 == VM == 意向
#[test]
fn m3_twelve_problems_green() {
    const IDS: [&str; 12] = [
        "Q016", "Q030", "Q031", "Q032", "Q033", "Q034", "Q035", "Q036", "Q040", "Q041", "Q043",
        "Q044",
    ];
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| IDS.contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 12, "题集应含 M3 的 12 题");
    for c in &cases {
        let n = compile_src(&c.program);
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "{}：退出码", c.id);
        assert!(
            out2.is_empty(),
            "{}：不应有诊断，实得 {:?}",
            c.id,
            String::from_utf8_lossy(&out2)
        );
        let want_vm = vm_output(&common::sandbox_io(
            &c.program,
            "native",
            &["梦.txt", "梦.bin", "梦2.bin", "梦3.bin"],
        ));
        let want_vm_nl: Vec<u8> = if want_vm.is_empty() {
            vec![]
        } else {
            let mut v = want_vm.clone();
            v.push(b'\n');
            v
        };
        assert_eq!(out1, want_vm_nl, "{}：原生输出 != VM 输出", c.id);
        if !want_vm.is_empty() {
            assert_eq!(
                String::from_utf8_lossy(&out1[..out1.len() - 1]),
                c.expected,
                "{}：原生 != 意向",
                c.id
            );
        }
    }
}

/// 调用形态：零参/嵌套/实参含调用/无结果得空/空判等/函数同一性
#[test]
fn m3_calls_and_returns() {
    native_matches_vm("函数 f() { 结果 42 }\n文本：f()");
    native_matches_vm("函数 恒(x) { 结果 x }\n文本：恒(恒(恒(7)))");
    native_matches_vm("函数 加(a, b) { 结果 a + b }\n文本：加(加(1, 2), 加(3, 4))");
    // D037：无 结果 → 空；空可打印可传递（D055 禁令：空不参与比较——VM 同拒）
    native_matches_vm("函数 只喊() { 文本：【嗨】 }\n文本：只喊()\n名 x = 只喊()\n文本：x");
    // 函数按同一性（D055）
    native_matches_vm(concat!(
        "函数 加(a, b) { 结果 a + b }\n",
        "名 f = 加\n名 g = 加\n",
        "文本：f == g\n",
        "函数 造() { 名 n = 0 结果 函数() { n += 1 结果 n } }\n",
        "名 a = 造()\n名 b = 造()\n",
        "文本：a == a\n文本：a == b\n",
    ));
}

/// 缺省参数：混合缺省、引用前参、缺省含调用
#[test]
fn m3_default_params() {
    native_matches_vm(
        "函数 f(a, b = 5, c = 10) { 结果 a + b + c }\n文本：f(1)\n文本：f(1, 2)\n文本：f(1, 2, 3)",
    );
    native_matches_vm("函数 g(a, b = a * 2) { 结果 b }\n文本：g(3)\n文本：g(3, 100)");
    native_matches_vm("函数 加(a, b) { 结果 a + b }\n函数 h(a, b = 加(a, 1)) { 结果 a + b }\n文本：h(5)\n文本：h(5, 1)");
}

/// D101：默认参数 callee 作用域——树/VM/原生三端逐字。
/// （m3_default_params 只比 native↔VM，树端按 caller 求值的分裂因此漏过 196 绿。）
#[test]
fn d101_default_param_scope_three_backends() {
    let src = "名 a = 100\n\
               函数 f(a, b = a + 1) { 结果 b }\n\
               文本：f(1)\n\
               文本：f(1, 5)";
    let want = b"2\n5".to_vec();
    assert_eq!(tree_output(src), want, "树");
    assert_eq!(vm_output(src), want, "VM");
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(
        out2.is_empty(),
        "原生诊断：{:?}",
        String::from_utf8_lossy(&out2)
    );
    let mut want_nl = want.clone();
    want_nl.push(b'\n');
    assert_eq!(out1, want_nl, "原生");
}

/// D182：缺省参数·后参不可见——树/VM/原生三端逐字。
/// （曾：树回落定义域＝99，VM/原生/自举链取后参槽＝空——三路分裂且**静默错值**；
///  修法＝缺省块编译期遮蔽后参——宿主 bytecode.rs `Cur.param_vis` ＋ 镜像
///  编译器.tsnow `参数可见界` 同位同义；后参不可见⇒名字回落定义域，
///  与树端 call_closure 的逐个绑定同序。Python 模型：不采 JS 的 TDZ 运行时错，
///  更不采 Ruby 的 nil 静默形。）
#[test]
fn d182_default_param_later_param_three_backends() {
    let src = "名 b = 99\n\
               函数 f(a = b, b = 2) { 结果 a }\n\
               文本：f()\n\
               函数 g(a = c, c = 2) { 结果 a }\n\
               尝试 { 文本：g() } 接住 (e) { 文本：e }";
    let want = "99\n未定义的变量：c";
    assert_eq!(tree_output(src), want.as_bytes().to_vec(), "树");
    assert_eq!(vm_output(src), want.as_bytes().to_vec(), "VM");
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(
        out2.is_empty(),
        "原生诊断：{:?}",
        String::from_utf8_lossy(&out2)
    );
    assert_eq!(String::from_utf8_lossy(&out1), format!("{}\n", want), "原生");
}

/// D182：性能章（Y01/Y02/Y04）**确定性结果**机器裁决——此前零裁决：M6 矩阵的
/// `BENCH` 只是豁免名单，`832040`／`50000005000000`／`1000000` 三值在 tests/
/// 全目录零命中；树与 VM 同时错（共用 ops.rs）时白名单不含 Y 章故无人发现。
///
/// 题集 Y 章梦码带耗时打印（非确定）故不入白名单；本围栏取其**同形无计时**
/// 版本，逐字断言题集意向值。规模分档（原生模拟器逐指令解释，故原生取小规模
/// 同形值；全量值在快端钉死——Y02 的树端 1000 万次实测 3.96s，性能章定位，
/// 不进默认套件；该值另见 性能档案）：
/// - Y01 `fib(30)`＝832040：树/VM 全量；原生取 fib(20)（模拟器逐指令，见下）；
/// - Y02 累加 1..N：N=10 万（三端全量＝5000050000）＋N=1000 万全量值（VM 侧）；
/// - Y04 串长 1..N：N=1 千（三端全量＝10000）＋N=10 万全量值（VM 侧）。
#[test]
fn d182_bench_chapter_deterministic_values() {
    // —— Y01：fib(30) = 832040 ——
    let y01 = "函数 斐(n) {\n\
               \x20 如果 n <= 2 {\n\
               \x20   结果 1\n\
               \x20 }\n\
               \x20 结果 斐(n - 1) + 斐(n - 2)\n\
               }\n\
               文本：斐(30)";
    assert_eq!(
        String::from_utf8_lossy(&tree_output(y01)),
        "832040",
        "树 Y01"
    );
    assert_eq!(String::from_utf8_lossy(&vm_output(y01)), "832040", "VM Y01");
    // 原生侧取 fib(20)＝6765——模拟器逐指令解释，fib(30) 约 8s 不进默认套件；
    // 全量值 832040 由树/VM 钉死（原生递归面另由 native 套件既有围栏覆盖）
    let n = compile_src(
        "函数 斐(n) {\n\
         \x20 如果 n <= 2 {\n\
         \x20   结果 1\n\
         \x20 }\n\
         \x20 结果 斐(n - 1) + 斐(n - 2)\n\
         }\n\
         文本：斐(20)",
    );
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0, "原生 Y01 诊断：{:?}", String::from_utf8_lossy(&out2));
    assert_eq!(String::from_utf8_lossy(&out1), "6765\n", "原生 Y01");

    // —— Y02：累加 1..N ——
    let y02 = |n: u32| {
        format!(
            "名 和 = 0\n\
             循环 i 从 1 到 {} {{\n\
             \x20 和 += i\n\
             }}\n\
             文本：和",
            n
        )
    };
    assert_eq!(
        String::from_utf8_lossy(&tree_output(&y02(100_000))),
        "5000050000",
        "树 Y02"
    );
    assert_eq!(
        String::from_utf8_lossy(&vm_output(&y02(100_000))),
        "5000050000",
        "VM Y02"
    );
    let n = compile_src(&y02(100_000));
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0, "原生 Y02 诊断：{:?}", String::from_utf8_lossy(&out2));
    assert_eq!(String::from_utf8_lossy(&out1), "5000050000\n", "原生 Y02");
    // 全量值（题集意向）：VM 侧钉死——树端 3.96s 不进默认套件
    assert_eq!(
        String::from_utf8_lossy(&vm_output(&y02(10_000_000))),
        "50000005000000",
        "VM Y02 全量"
    );

    // —— Y04：字符串长大 1..N ——
    let y04 = |n: u32| {
        format!(
            "名 s = 【】\n\
             名 块 = 【十十十十十十十十十十】\n\
             循环 i 从 1 到 {} {{\n\
             \x20 s = s + 块\n\
             }}\n\
             文本：长度(s)",
            n
        )
    };
    assert_eq!(
        String::from_utf8_lossy(&tree_output(&y04(1_000))),
        "10000",
        "树 Y04"
    );
    assert_eq!(
        String::from_utf8_lossy(&vm_output(&y04(1_000))),
        "10000",
        "VM Y04"
    );
    let n = compile_src(&y04(1_000));
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0, "原生 Y04 诊断：{:?}", String::from_utf8_lossy(&out2));
    assert_eq!(String::from_utf8_lossy(&out1), "10000\n", "原生 Y04");
    // 全量值（题集意向）：VM 侧钉死——原生模拟器逐指令解释 10 万次拼接过慢
    assert_eq!(
        String::from_utf8_lossy(&vm_output(&y04(100_000))),
        "1000000",
        "VM Y04 全量"
    );
}

/// D182：递归过深文案三端同形——「递归过深（栈 N 层，顶层 <名>）」。
/// （曾：VM 的排序键回调路径（`invoke_sync`）硬编码「栈 2000 层」且缺顶层名，
///  与树/原生的全形分裂；原生本已是全形 DEEP_A/B/C。）
#[test]
fn d182_recursion_depth_message_parity() {
    let src = "函数 键(x) { 结果 排序([1], 键)[0] }\n\
               尝试 { 文本：排序([3, 1, 2], 键) } 接住 (e) { 文本：e }";
    // 树与 VM 的嵌套回调都在 Rust 栈上递归 2001 层——须进大栈线程（D073 房规：
    // 默认线程 8MB 栈实测天花板 ≈700 层）
    let (out_t, out_v) = tansnow::interp::with_big_stack(move || {
        let lexed = lexer::lex(src).unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let mut it = tansnow::interp::Interp::new();
        it.run(&stmts).unwrap_or_else(|d| panic!("树: {}", d));
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        vm::run(&fp, &mut vout).unwrap_or_else(|d| panic!("VM: {}", d));
        (
            it.out.join("\n").into_bytes(),
            vout.join("\n").into_bytes(),
        )
    });
    assert_eq!(
        String::from_utf8_lossy(&out_t),
        "递归过深（栈 2001 层，顶层 键）",
        "树"
    );
    assert_eq!(out_v, out_t, "VM 应与树逐字同");
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(
        out2.is_empty(),
        "原生诊断：{:?}",
        String::from_utf8_lossy(&out2)
    );
    assert_eq!(
        String::from_utf8_lossy(&out1),
        "递归过深（栈 2001 层，顶层 键）\n",
        "原生"
    );
}

/// 闭包：按引用捕获写穿、每轮新绑定（D032）、多层链
#[test]
fn m3_closures() {
    // 两个闭包共享同一捕获（写穿互通）
    native_matches_vm(concat!(
        "函数 造() {\n",
        "  名 n = 0\n",
        "  名 加一 = 函数() { n += 1 }\n",
        "  名 读 = 函数() { 结果 n }\n",
        "  加一()\n",
        "  加一()\n",
        "  结果 读()\n",
        "}\n",
        "文本：造()\n",
    ));
    // D032：循环内造闭包存全局，循环后调用 → 捕获当轮的 i
    native_matches_vm(concat!(
        "名 f = 0\n",
        "循环 i 从 1 到 3 {\n",
        "  如果 i == 2 {\n",
        "    f = 函数() { 结果 i }\n",
        "  }\n",
        "}\n",
        "文本：f()\n",
    ));
    // 闭包工厂链（三层 upvalue 链透传：C 捕 x（隔层透传）与 y（父局部））
    native_matches_vm(concat!(
        "函数 A(x) {\n",
        "  函数 B(y) {\n",
        "    函数 C(z) { 结果 x + y + z }\n",
        "    结果 C\n",
        "  }\n",
        "  结果 B\n",
        "}\n",
        "名 b = A(100)\n",
        "名 c = b(20)\n",
        "文本：c(3)\n",
    ));
}

/// D212：多帧原生走链 twin——die 于被调深处（内/外/主 三帧），原生 stderr
/// （剥前缀）== VM Display 行＋按 d.trace 重建的调用栈块（逐字）；走链
/// 分类法之昙雪帧 die 正形（helper die／主帧直 die 由 m3/fuzz 网同拍）。
#[test]
fn d212_native_trace_multiframe() {
    native_diag_full("函数 内() {\n  名 a = [1]\n  文本：a[3]\n}\n函数 外() { 内() }\n外()\n", "");
}
/// 诊断路径：参数过多/缺少参数/调用非函数/递归过深（含边界两侧）
#[test]
fn m3_diagnostics() {
    native_diag(
        "函数 f(a) { 结果 a }\n文本：f(1, 2)",
        "参数过多（需要 1 个）",
    );
    native_diag("函数 f(a) { 结果 a }\n文本：f()", "缺少参数：a");
    native_diag("函数 f(a, b) { 结果 a }\n文本：f(1)", "缺少参数：b");
    native_diag("名 x = 1\n文本：x()", "只能调用函数，得到 数");
    native_diag("文本：【ab】()", "只能调用函数，得到 文字");
    native_diag("文本：true()", "只能调用函数，得到 真假值");
    // 递归过深：VM 护栏 frames.len() > 2000（含 main）——原生 g_depth 同形
    // 是偶(1999) 恰需 2000 次调用（峰值 2001 帧）→ 两后端都成功
    native_matches_vm(concat!(
        "函数 是奇(n) { 如果 n == 0 { 结果 false } 结果 是偶(n - 1) }\n",
        "函数 是偶(n) { 如果 n == 0 { 结果 true } 结果 是奇(n - 1) }\n",
        "文本：是偶(1999)\n",
    ));
    // 是偶(2000) 需第 2001 次调用 → 当场击毙（栈 2001 层，顶层=调用方 是奇）
    let deep = concat!(
        "函数 是奇(n) { 如果 n == 0 { 结果 false } 结果 是偶(n - 1) }\n",
        "函数 是偶(n) { 如果 n == 0 { 结果 true } 结果 是奇(n - 1) }\n",
        "文本：是偶(2000)\n",
    );
    {
        // VM 同错（消息含层数与顶层名）——双后端一致错误形态
        let lexed = lexer::lex(deep).unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        let mut out = vec![];
        let err = vm::run(&fp, &mut out).unwrap_err().to_string();
        assert!(err.contains("递归过深（栈 2001 层"), "VM 实得 {}", err);
        assert!(err.contains("顶层 是奇"), "VM 实得 {}", err);
    }
    let n = compile_src(deep);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 127, "递归过深走 rt_die");
    assert!(out1.is_empty());
    let msg = String::from_utf8_lossy(&out2);
    assert!(msg.contains("递归过深（栈 2001 层"), "原生实得 {}", msg);
    assert!(msg.contains("顶层 是奇"), "原生实得 {}", msg);
}

/// D291：栈字节护栏——大帧×浅递归须显式 die（帧数护栏只管层数，曾直达
/// SIGSEGV）。30,000 局部≈480 KiB/帧；600 层远超模拟器 256 MiB 栈——无护栏
/// 时越域/真机崩，有护栏在 ~8 层处 exit 127「栈空间不足」。
#[test]
fn d291_native_stack_bytes_guard() {
    use std::fmt::Write as _;
    let mut src = String::from("函数 深(n) {\n");
    for i in 0..30_000 {
        writeln!(src, "  名 a{i} = 0").unwrap();
    }
    src.push_str("  如果 n <= 0 { 结果 0 }\n  结果 深(n - 1)\n}\n文本：深(600)\n");
    let n = compile_src(&src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 127, "栈字节护栏走 rt_die");
    assert!(out1.is_empty());
    let msg = String::from_utf8_lossy(&out2);
    assert!(msg.contains("递归过深（栈空间不足）"), "原生实得 {}", msg);
}

/// D385：槽址辅助（RW 段基址＋全局表＋…——elf.rs 布局同构：十六槽区；全局表大小
/// 由 memsz 反推）。which：0＝StackLimit、1＝DepthMax
fn slot_addr(n: &native::NativeOut, which: u64) -> u64 {
    use native::runtime::{TRY_CAP, TRY_REC};
    let b = &n.img;
    let p2 = 64 + 56;
    let rw_vaddr = ld64(b, p2 + 16);
    let try_cap = TRY_CAP * TRY_REC as u64;
    let g = ld64(b, p2 + 40) - 128 - try_cap - native::HEAP;
    rw_vaddr + g + try_cap + 112 + 8 * which
}

/// D385：运行时自管栈的两个档位——`TANSNOW_STACK`（字节）夹在 [256 KiB, 4 GiB]、
/// `TANSNOW_DEPTH`（帧）夹在 [256, 2^24]；未设＝4 MiB／2000（既有语义）。入口不读
/// RLIMIT_STACK：自用栈由 mmap 映射，界＝新栈顶 − 预算（预算＝映射长 − 预留 4 MiB）。
/// 取经 Go `runtime/debug.SetMaxStack`（栈上限是运行时自己的档位）与 Rust 线程的
/// `RUST_MIN_STACK`（栈大小经环境变量显式给）。
#[test]
fn d385_runtime_stack_knobs() {
    const MIB: u64 = 1 << 20;
    let n = compile_src("文本：【好】");
    let (lim, dmax) = (slot_addr(&n, 0), slot_addr(&n, 1));
    let probe = |env: &[&str]| {
        let mut e = Emu::new(&n.img).unwrap();
        e.env = env.iter().map(|s| s.to_string()).collect();
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(e.exit, 0, "启动即过：env={env:?}");
        let (base, len) = e.mmap_last.expect("入口应 mmap 自用栈");
        assert!(base + len <= BASE + MEM as u64, "映射越出模拟内存");
        (base + len - e.rd64(lim), e.rd64(dmax))
    };
    assert_eq!(probe(&[]), (4 * MIB, 2000), "未设＝缺省档（既有语义）");
    assert_eq!(probe(&["TANSNOW_STACK=16777216"]), (16 * MIB, 2000));
    assert_eq!(probe(&["TANSNOW_STACK=1234567"]), (1234567, 2000), "非整页值原样入界");
    assert_eq!(probe(&["TANSNOW_STACK=1"]), (256 * 1024, 2000), "低于下限取下限");
    assert_eq!(probe(&["TANSNOW_STACK="]), (4 * MIB, 2000), "空值＝未设");
    assert_eq!(probe(&["TANSNOW_STACK=abc"]), (4 * MIB, 2000), "非数字＝未设");
    assert_eq!(probe(&["TANSNOW_STACK=12abc"]), (4 * MIB, 2000), "非法后缀＝未设（不取前缀 12）");
    assert_eq!(probe(&["TANSNOW_STACK=16777216x"]), (4 * MIB, 2000), "合法数字＋非法后缀＝未设");
    assert_eq!(probe(&["TANSNOW_STACKX=16777216"]), (4 * MIB, 2000), "前缀须整词");
    assert_eq!(
        probe(&["TANSNOW_HEAP=3221225472", "TANSNOW_STACK=2097152"]),
        (2 * MIB, 2000),
        "堆帽变量不扰栈档"
    );
    assert_eq!(probe(&["TANSNOW_DEPTH=777"]), (4 * MIB, 777));
    assert_eq!(probe(&["TANSNOW_DEPTH=12abc"]), (4 * MIB, 2000), "帧档非法后缀＝未设");
    assert_eq!(probe(&["TANSNOW_DEPTH=5"]), (4 * MIB, 256), "低于下限取下限");
    assert_eq!(probe(&["TANSNOW_DEPTH=99999999"]), (4 * MIB, 1 << 24), "高于上限取上限");
    assert_eq!(
        probe(&["TANSNOW_STACK=31457280", "TANSNOW_DEPTH=65536"]),
        (30 * MIB, 65536),
        "两档并存"
    );
    // 多次出现取末次（环境数组顺序扫描）
    assert_eq!(
        probe(&["TANSNOW_STACK=2097152", "TANSNOW_STACK=5242880"]),
        (5 * MIB, 2000)
    );
}

/// D385：档位真生效——同一枚 ELF（字节不随环境变）：缺省档下 8,000 局部×60 层
/// （≈7.7 MiB）在 4 MiB 预算处 die，`TANSNOW_STACK=16 MiB` 即跑通；帧数档：3,000 层
/// 递归缺省报「栈 2001 层」，`TANSNOW_DEPTH=10000` 跑通。mmap 失败时回退入口栈
/// （预算退回 4 MiB），程序照常可跑。全程不读 RLIMIT_STACK。
#[test]
fn d385_runtime_stack_takes_effect() {
    use std::fmt::Write as _;
    let mut deep = String::from("函数 深(n) {\n");
    for i in 0..8_000 {
        writeln!(deep, "  名 a{i} = 0").unwrap();
    }
    deep.push_str("  如果 n <= 0 { 结果 0 }\n  结果 深(n - 1)\n}\n文本：深(60)\n");
    let nd = compile_src(&deep);
    let run = |n: &native::NativeOut, env: &[&str]| {
        let mut e = Emu::new(&n.img).unwrap();
        e.env = env.iter().map(|s| s.to_string()).collect();
        e.setup_initial_stack();
        e.run().unwrap();
        (e.exit, e.out1.clone(), e.out2.clone())
    };
    let (code, out, err) = run(&nd, &[]);
    assert_eq!(code, 127, "缺省档：4 MiB 预算处显式 die");
    assert!(out.is_empty());
    assert!(String::from_utf8_lossy(&err).contains("递归过深（栈空间不足）"));
    let (code, out, err) = run(&nd, &["TANSNOW_STACK=16777216"]);
    assert_eq!(code, 0, "栈档 16 MiB：{}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"0\n");

    let nr = compile_src("函数 递(n) {\n  如果 n <= 0 { 结果 0 }\n  结果 递(n - 1)\n}\n文本：递(3000)\n");
    let (code, out, err) = run(&nr, &[]);
    assert_eq!(code, 127);
    assert!(out.is_empty());
    assert!(
        String::from_utf8_lossy(&err).contains("递归过深（栈 2001 层"),
        "缺省帧档 2000：{}",
        String::from_utf8_lossy(&err)
    );
    let (code, out, err) = run(&nr, &["TANSNOW_DEPTH=10000"]);
    assert_eq!(code, 0, "帧档 10000：{}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"0\n");

    // 回退：mmap 失败——留在入口栈，预算退回 4 MiB
    let nh = compile_src("文本：【回退】");
    let mut e = Emu::new(&nh.img).unwrap();
    e.mmap_fail = true;
    let rsp0 = e.r[RSP];
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    assert_eq!(e.out1, "回退\n".as_bytes());
    let lim = e.rd64(slot_addr(&nh, 0));
    assert!(lim < rsp0 && lim >= rsp0 - 4 * 1024 * 1024, "回退界应在入口栈 4 MiB 内");
    assert!(e.mmap_last.is_none());
}

// ==================== M4：容器与内置与 IO（施工中——m4a 为状态灯） ====================

/// M4a 验收（施工状态灯）：章 5 容器 Q050–Q057 + X10 原生 == VM == 意向。
/// 容器（BuildArr/BuildDict/IndexGet/IndexSet/迭代/打印形/深相等）归 M4a——见
/// 《docs/阶段4实施计划.md》§六之五施工图。
#[test]
fn m4a_container_problems_green() {
    const IDS: [&str; 9] = [
        "Q050", "Q051", "Q052", "Q053", "Q054", "Q055", "Q056", "Q057", "X10",
    ];
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| IDS.contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 9, "题集应含 M4a 的 9 题");
    for c in &cases {
        let n = compile_src(&c.program);
        let (out1, out2, code) = run_emu(&n.img);
        // VM 同源裁决；错误题（X10：循环变量出体即未定义——D036）走诊断形态
        let lexed = lexer::lex(&c.program).unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        if let Err(d) = vm::run(&fp, &mut vout) {
            assert_eq!(code, 127, "{}：错误题退出码", c.id);
            let want_nl: Vec<u8> = if vout.is_empty() {
                vec![]
            } else {
                let mut v = vout.join("\n").into_bytes();
                v.push(b'\n');
                v
            };
            assert_eq!(out1, want_nl, "{}：错误题 stdout != VM", c.id);
            let em = String::from_utf8_lossy(&out2);
            assert!(
                em.contains("未定义的变量") && d.to_string().contains("未定义的变量"),
                "{}：诊断同键，原生 {:?} vs VM {}",
                c.id,
                em,
                d
            );
            continue;
        }
        assert_eq!(code, 0, "{}：退出码", c.id);
        assert!(
            out2.is_empty(),
            "{}：不应有诊断，实得 {:?}",
            c.id,
            String::from_utf8_lossy(&out2)
        );
        let want_vm = vout.join("\n").into_bytes();
        let want_vm_nl: Vec<u8> = if want_vm.is_empty() {
            vec![]
        } else {
            let mut v = want_vm.clone();
            v.push(b'\n');
            v
        };
        assert_eq!(out1, want_vm_nl, "{}：原生输出 != VM 输出", c.id);
        if !want_vm.is_empty() {
            assert_eq!(
                String::from_utf8_lossy(&out1[..out1.len() - 1]),
                c.expected,
                "{}：原生 != 意向",
                c.id
            );
        }
    }
}

/// M4b 验收（施工状态灯）：内置全族九件（含/是空/转字/引/类型/数值/拆行/列/时钟）
/// 尖刺差分 ＋ 归位七题（Q017/Q042/Q060–Q064）原生 == VM == 意向。
/// IO/随机族（写读文件/参数表/读行/设种子/随机）归 M4d——施工图 §六之五。
#[test]
fn m4b_builtin_problems_green() {
    // —— 归位题：题集抽取（Q017 需长度、Q042/Q060–Q064 需高阶函数——M3 能力＋M4a 追加）——
    const IDS: [&str; 7] = ["Q017", "Q042", "Q060", "Q061", "Q062", "Q063", "Q064"];
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| IDS.contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 7, "题集应含 M4b 归位的 7 题");
    for c in &cases {
        let n = compile_src(&c.program);
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "{}：退出码", c.id);
        assert!(
            out2.is_empty(),
            "{}：不应有诊断，实得 {:?}",
            c.id,
            String::from_utf8_lossy(&out2)
        );
        let want_vm = vm_output(&common::sandbox_io(
            &c.program,
            "native",
            &["梦.txt", "梦.bin", "梦2.bin", "梦3.bin"],
        ));
        let mut want_nl = want_vm.clone();
        if !want_nl.is_empty() {
            want_nl.push(b'\n');
        }
        assert_eq!(out1, want_nl, "{}：原生输出 != VM 输出", c.id);
        if !want_vm.is_empty() {
            assert_eq!(
                String::from_utf8_lossy(&out1[..out1.len() - 1]),
                c.expected,
                "{}：原生 != 意向",
                c.id
            );
        }
    }
    // —— 尖刺差分：九内置逐件（正常路径 native==VM；诊断路径 native_diag）——
    // 含：数组深比（含嵌套/文字）＋字典查键
    native_matches_vm("文本：含([1, 2, 3], 2)\n文本：含([1, 2, 3], 9)");
    native_matches_vm("文本：含([【甲】, 【乙】], 【乙】)");
    native_matches_vm("文本：含([[1], [2, 3]], [2, 3])");
    native_matches_vm("名 d = {【甲】: 1, 【乙】: 2}\n文本：含(d, 【甲】)\n文本：含(d, 【丙】)");
    native_diag("文本：含(1, 1)", "含的第一参数需要是数组/字典，得到 数");
    native_diag("文本：含({【甲】: 1}, 2)", "字典查键需要文字");
    // 是空：三容器形态
    native_matches_vm("文本：是空(【】)\n文本：是空([])\n文本：是空([1])\n文本：是空(【a】)");
    native_matches_vm("文本：是空({})\n文本：是空({【k】: 1})");
    native_diag("文本：是空(1)", "是空 的参数需要容器，得到 数");
    // 转字：D034 顶打印形
    native_matches_vm("文本：转字(1)\n文本：转字(1.5)\n文本：转字(【ab】)");
    native_matches_vm("文本：转字([1, 2])\n文本：转字({【k】: 1})\n文本：转字(真)");
    // 引：文字加半角引号
    native_matches_vm("文本：引(【ab】)");
    native_diag("文本：引(1)", "引 的参数需要是文字，得到 数");
    // 类型：type_name 全谱（内置函数亦「函数」——value.rs 单一事实源）
    native_matches_vm(
        "函数 f() { 结果 1 }\n文本：类型(1)\n文本：类型(1.5)\n文本：类型(【a】)\n文本：类型(真)\n文本：类型([1])\n文本：类型({【a】: 1})\n文本：类型(f)\n文本：类型(长度)",
    );
    // 数值：首字符须 ASCII 数位
    // 审计修复翻转：多字符 数值 曾三端一致静默取首字符（「72」→1）——
    // 单字符契约三端对齐后 die（见 tiku::audit3_guards）
    native_matches_vm("文本：数值(【7】)");
    native_diag("文本：数值(【72】)", "数值 需要单个数字字符");
    native_diag("文本：数值(【a】)", "数值 需要单个数字字符");
    native_diag("文本：数值(【】)", "数值 需要单个数字字符");
    native_diag("文本：数值(1)", "数值 的参数需要是文字，得到 数");
    // 拆行：\n 切分；空串→空数组
    native_matches_vm("文本：拆行(【a\\nb】)");
    native_matches_vm("文本：拆行(【】)");
    native_matches_vm("文本：拆行(【a\\nb\\nc】)\n文本：长度(拆行(【a\\nb\\nc】))");
    native_diag("文本：拆行(1)", "拆行 的参数需要是文字，得到 数");
    // 列：变参构造（含零参）
    native_matches_vm("文本：列(1, 2, 3)\n文本：列()\n文本：长度(列(【甲】, 【乙】))");
    // 时钟：值非确定——类型裁决（epoch 秒浮点）
    native_matches_vm("文本：类型(时钟())");
}

/// M4c 验收（施工状态灯）：错误处理——Q070–Q074（未捕获三题＝错误题形态；
/// 尝试/接住 两题正常）＋行为围栏九条。施工图 §六之八。
#[test]
fn m4c_try_problems_green() {
    const IDS: [&str; 5] = ["Q070", "Q071", "Q072", "Q073", "Q074"];
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| IDS.contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 5, "题集应含 M4c 的 5 题");
    for c in &cases {
        let n = compile_src(&c.program);
        let (out1, out2, code) = run_emu(&n.img);
        let lexed = lexer::lex(&c.program).unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        match vm::run(&fp, &mut vout) {
            Err(d) => {
                // 错误题（Q070–072）：未捕获 → exit 127 + stdout 对拍 + 诊断同键
                assert_eq!(code, 127, "{}：错误题退出码", c.id);
                let want: Vec<u8> = vout.join("\n").into_bytes();
                assert_eq!(out1, want, "{}：错误题 stdout != VM", c.id);
                let em = String::from_utf8_lossy(&out2);
                // D064：剥既定前缀后**逐字**比对（含「（第 N 行）」）——曾 split("（第")
                // 把行号整段丢掉，原生无行号也被判绿。
                let em = em.trim_end();
                let em = em.strip_prefix("原生运行时：").unwrap_or(em);
                let want = d.to_string();
                let want = want.trim_start_matches("运行时错误：");
                // D212：头行＋调用栈块两面分比（块按 d.trace 独立重建——twin 钉）
                let (head, block) = match em.find("\n调用栈（内→外）：") {
                    Some(i) => (&em[..i], Some(&em[i..])),
                    None => (em, None),
                };
                assert_eq!(head, want, "{}：原生诊断面（文案＋行号）!= VM", c.id);
                assert_eq!(
                    block,
                    Some(trace_block_of(&d.trace).as_str()),
                    "{}：原生调用栈块 != VM trace",
                    c.id
                );
            }
            Ok(()) => {
                assert_eq!(code, 0, "{}：退出码", c.id);
                let want = vout.join("\n").into_bytes();
                let mut want_nl = want.clone();
                if !want_nl.is_empty() {
                    want_nl.push(b'\n');
                }
                assert_eq!(out1, want_nl, "{}：原生 != VM", c.id);
            }
        }
    }
    // —— 行为围栏（§六之八测试矩阵；`} 接住` 同行——语法要求）——
    // 无错尝试：catch 跳过、执行序正确
    native_matches_vm("尝试 { 文本：【平安】 } 接住 (错误) { 文本：【不应到这】 }\n文本：【完】");
    // 嵌套两层：内层接内层、外层接外层
    native_matches_vm(concat!(
        "尝试 {\n",
        "  尝试 {\n",
        "    文本：1/0\n",
        "  } 接住 (e) { 文本：【内层】 }\n",
        "  文本：【中段】\n",
        "  文本：[1][5]\n",
        "} 接住 (e) { 文本：【外层】 }\n",
        "文本：【终】",
    ));
    // 错： 非文字（数/数组）→ fmt_top 形消息（D023）
    native_matches_vm("尝试 { 错：42 } 接住 (e) { 文本：e }");
    native_matches_vm("尝试 { 错：[1, 2] } 接住 (e) { 文本：e }");
    // 跨帧接住：函数内错、外层接住；接住后程序继续
    native_matches_vm(concat!(
        "函数 危(n) { 如果 n == 1 { 错：【内部失事】 } 结果 1 }\n",
        "尝试 { 危(1) } 接住 (e) { 文本：e }\n",
        "文本：危(0)",
    ));
    // 接住后递归护栏不泄漏（Depth 恢复实证：接住后再深递归 1900 层正常、2000 层照死）
    native_matches_vm(concat!(
        "函数 危() { 错：【深】 }\n",
        "函数 奇(n) { 如果 n == 0 { 结果 真 } 结果 偶(n - 1) }\n",
        "函数 偶(n) { 如果 n == 0 { 结果 假 } 结果 奇(n - 1) }\n",
        "尝试 { 危() } 接住 (e) { 文本：e }\n",
        "文本：奇(1999)",
    ));
    // 死线（先期有输出——定制形态：exit 127 + stdout == VM + 同键 stderr）
    {
        let srcd = concat!(
            "函数 危() { 错：【深】 }\n",
            "函数 奇(n) { 如果 n == 0 { 结果 真 } 结果 偶(n - 1) }\n",
            "函数 偶(n) { 如果 n == 0 { 结果 假 } 结果 奇(n - 1) }\n",
            "尝试 { 危() } 接住 (e) { 文本：e }\n",
            "文本：奇(2000)",
        );
        let lexed = lexer::lex(srcd).unwrap();
        let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols).unwrap();
        let fp = bytecode::compile(&stmts);
        let mut vo = vec![];
        vm::run(&fp, &mut vo).unwrap_err(); // VM 也死——stdout 已收 深
        let n = compile_src(srcd);
        let (o1, o2, code) = run_emu(&n.img);
        assert_eq!(code, 127, "接住后深递归死线：退出码");
        let mut want = vo.join("\n").into_bytes();
        want.push(b'\n');
        assert_eq!(o1, want, "死线 stdout != VM");
        assert!(
            String::from_utf8_lossy(&o2).contains("递归过深"),
            "死线诊断同键，实得 {:?}",
            String::from_utf8_lossy(&o2)
        );
    }
    // 循环内多次接住
    native_matches_vm(concat!(
        "名 a = [1, 2, 3]\n",
        "循环 i 从 0 到 4 {\n",
        "  尝试 {\n",
        "    文本：a[i]\n",
        "  } 接住 (e) {\n",
        "    文本：【越界】\n",
        "  }\n",
        "}",
    ));
    // 字典缺键可接住
    native_matches_vm("名 d = {【甲】: 1}\n尝试 { 文本：d[【乙】] } 接住 (e) { 文本：e }");
    // 未接住 → 直死 127（try 栈空——错误从 catch 内再抛无人接）
    native_diag("尝试 { 1/0 } 接住 (e) { 文本：1/0 }", "除以零");
}

/// 自洽审计归位（2026-10-25 第二轮）：词法层与 D055 配套题原生转正——
/// X07 全角数字/X01 镜像子样/X13 列()＋全角下标/X15 ≥≠≤ 别名（原生与 VM 共用前端，
/// 词法归一后同字节码）；X12 为文件形态题（CRLF/BOM 归一在前端——LF 形置栏）。
/// IO/随机与 Pow 的编译期拒绝围栏均已随实装退役（M4d/M5a——见各验收测试）。
#[test]
fn audit_native_extra_green() {
    native_matches_vm("文本：１+２*３");
    native_matches_vm(
        "名 分数 = 85\n如果 分数 >= 90 ｛ 文本：【优】 ｝ 否则若 分数 >= 80 ｛ 文本：【良】 ｝ 否则 ｛ 文本：【不及格】 ｝",
    );
    native_matches_vm(
        "名 a = 列(1，2，3)\n文本：a【1】\na【0】 = 9\n文本：a\n名 d = ｛【k】: 3｝\n文本：d【【k】】",
    );
    native_matches_vm("文本：3 ≥ 3\n文本：3 ≠ 4\n文本：3 ≤ 2");
    native_matches_vm("文本：【你好，世界】");
    // IO/随机六件与 X14 ^= 均已实装（M4d/M5a）——编译期拒绝围栏退役
    native_matches_vm("名 m = 2\nm ^= 10\n文本：m");
}

/// M4d 验收（状态灯收官）：IO/随机六件＋章 9 十二题（Q080/Q081/Q084/Q092＋Q090–Q098）
/// 原生 == VM == 意向；尖刺差分走模拟器虚拟 FS（安全边界：被模拟代码宿主磁盘零接触）。
#[test]
fn m4d_io_random_problems_green() {
    const IDS: [&str; 12] = [
        "Q080", "Q081", "Q084", "Q092", "Q090", "Q091", "Q093", "Q094", "Q095", "Q096", "Q097",
        "Q098",
    ];
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| IDS.contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 12, "题集应含 M4d 的 12 题");
    for c in &cases {
        let n = compile_src(&c.program);
        // Q081 依赖上题文件（题集设计：读上题写的 梦.txt）——虚拟 FS 预置同内容
        let (out1, out2, code) = if c.id == "Q081" {
            let mut e = Emu::new(&n.img).unwrap();
            e.vfs.insert(
                "梦.txt".to_string(),
                "第一行\n第二行".to_string().into_bytes(),
            );
            let r = e.run();
            assert!(r.is_ok(), "Q081 模拟执行：{:?}", r);
            (e.out1.clone(), e.out2.clone(), e.exit)
        } else {
            run_emu(&n.img)
        };
        assert_eq!(code, 0, "{}：退出码", c.id);
        assert!(
            out2.is_empty(),
            "{}：不应有诊断，实得 {:?}",
            c.id,
            String::from_utf8_lossy(&out2)
        );
        let want_vm = vm_output(&common::sandbox_io(
            &c.program,
            "native",
            &["梦.txt", "梦.bin", "梦2.bin", "梦3.bin"],
        ));
        let mut want_nl = want_vm.clone();
        if !want_nl.is_empty() {
            want_nl.push(b'\n');
        }
        assert_eq!(out1, want_nl, "{}：原生 != VM", c.id);
        if !want_vm.is_empty() {
            assert_eq!(
                String::from_utf8_lossy(&out1[..out1.len() - 1]),
                c.expected,
                "{}：原生 != 意向",
                c.id
            );
        }
    }
    // —— 尖刺：LCG 逐位（含默认种子 0→金种子路径）——
    native_matches_vm("设种子(42)\n循环 i 从 1 到 5 {\n  文本：随机(1, 6)\n}");
    // 未设种子（进程初值 0→金种子路径）——VM 以子进程跑（进程内 SEED 已被前序
    // 用例推进，跨用例不同源；子进程＝新进程＝种子 0，与原生 ELF 同起点）
    {
        let src = "循环 i 从 1 到 3 {\n  文本：随机(1, 100)\n}";
        std::fs::create_dir_all("build/wsl/real").unwrap();
        std::fs::write("build/wsl/real/unseeded.tsnow", src).unwrap();
        let vo = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg("build/wsl/real/unseeded.tsnow")
            .output()
            .expect("子进程 VM");
        let want = vo.stdout;
        let n = compile_src(src);
        let (o1, o2, code) = run_emu(&n.img);
        assert_eq!(code, 0);
        assert!(o2.is_empty());
        assert_eq!(o1, want, "未设种子序列：原生 != VM 子进程");
    }
    native_matches_vm("设种子(7)\n文本：随机(5, 5)"); // 单点区间（自设种子——VM 种子为进程级）
    native_diag("文本：随机(5, 1)", "随机的下界大于上界");
    native_diag("文本：随机(【a】, 1)", "随机 的下界需要整数");
    native_diag("文本：设种子(【a】)", "设种子 需要整数");
    // —— 尖刺：写读文件（虚拟 FS 内往返；\n 原样 D047）——
    native_matches_vm(&common::sandbox_io(
        "写文件(【沙.txt】, 【甲\\n乙】)\n文本：读文件(【沙.txt】)",
        "native",
        &["沙.txt"],
    ));
    native_matches_vm(&common::sandbox_io(
        "写文件(【s.txt】, 【x】)\n文本：长度(读文件(【s.txt】))",
        "native",
        &["s.txt"],
    ));
    native_diag("文本：写文件(1, 【a】)", "文件名需要是文字，得到 数");
    native_diag("文本：写文件(【a】, 2)", "内容需要是文字，得到 数");
    native_diag("文本：读文件(【无此文件.txt】)", "读文件失败");
    // —— 尖刺：CRLF 归一（预置 \r\n 与孤立 \r 两形态——VM replace 语义逐字）——
    {
        let n = compile_src("文本：读文件(【换.txt】)");
        let mut e = Emu::new(&n.img).unwrap();
        e.vfs.insert(
            "换.txt".to_string(),
            "甲\r\n乙\r丙\n".to_string().into_bytes(),
        );
        e.run().unwrap();
        let want: Vec<u8> = "甲\n乙\n丙\n\n".to_string().into_bytes();
        assert_eq!(e.out1, want, "CRLF 归一：甲\\r\\n乙\\r丙\\n → 三行裸 \\n");
        assert_eq!(e.exit, 0);
    }
    // —— 尖刺：参数表（多参形态——VM 进程内实参不可控，按字面断言；
    //     与真机层的带参执行互为印证）——
    {
        let n = compile_src("循环 a 于 参数表() {\n  文本：a\n}");
        let mut e = Emu::new(&n.img).unwrap();
        e.argv = vec!["p.elf".into(), "甲".into(), "乙".into()];
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(e.out1, "甲\n乙\n".as_bytes(), "参数表多参回显");
        let n0 = compile_src("文本：长度(参数表())");
        let mut e0 = Emu::new(&n0.img).unwrap();
        e0.run().unwrap();
        assert_eq!(e0.out1, b"0\n", "零参 → 空数组");
    }
    // —— 尖刺：读行（预置 stdin；回车剥离；EOF 显式停——D065 流终律）——
    {
        let n = compile_src("文本：读行()\n文本：读行()");
        let mut e = Emu::new(&n.img).unwrap();
        e.stdin_buf = "你好\r\n第二行".to_string().into_bytes();
        e.run().unwrap();
        let want: Vec<u8> = "你好\n第二行\n".to_string().into_bytes();
        assert_eq!(e.out1, want, "读行两行（回车剥离）");
        assert_eq!(e.exit, 0);
    }
    {
        let n = compile_src("文本：读行()\n文本：读行()\n文本：读行()");
        let mut e = Emu::new(&n.img).unwrap();
        e.stdin_buf = "你好\r\n第二行".to_string().into_bytes();
        e.run().unwrap();
        assert_eq!(e.exit, 127, "第三次读行应显式停");
        let err = String::from_utf8_lossy(&e.out2);
        assert!(
            err.contains("读行：已到输入末尾（第 3 行）"),
            "实得 {}",
            err
        );
    }
}

/// M5a 验收（施工状态灯）：乘方 i64 域——特例族/右结合/边界/溢出与浮点缓付围栏；
/// X14 归位（^= 与 //=）。升格 bignum 族归 M5b（§六之十一施工图——体量重裁拆步）。
#[test]
fn m5_bigint_green() {
    // —— X14 归位（白名单第 69 题）——
    native_matches_vm(
        "名 n = 7\nn //= 2\n文本：n\n名 m = 2\nm ^= 10\n文本：m\n名 x = 0 - 7\nx //= 2\n文本：x",
    );
    // —— pow i64 域差分——
    native_matches_vm("文本：2 ^ 62"); // i64 域顶格
    native_matches_vm("文本：2 ^ 3 ^ 2"); // 右结合 512
    native_matches_vm("文本：0 - 2 ^ 2"); // −4
    native_matches_vm("文本：0 ^ 0\n文本：1 ^ 999999\n文本：0 - 1 ^ 1001"); // 特例族
    native_matches_vm("文本：3 ^ 39"); // 4.05e18 域内
    native_matches_vm("文本：0 - 3 ^ 39"); // 负底数
                                           // —— 围栏（est/指数/浮点缓付——VM 同序同文）——
    native_matches_vm("文本：2 ^ 63"); // 溢出升格（M5b 翻转对拍——原「超出 i64」诊断）
    native_diag("文本：2 ^ 99999999", "结果过大"); // est 围栏（VM 同式先于计算）
    native_diag("文本：2 ^ 4294967296", "结果过大"); // M5-2：est 先于 u32（VM 同序）
    native_diag("文本：0 ^ (0 - 1)", "浮点结果溢出"); // M5-1：负指数先于特例族；M7：0^-1 → 1/0=inf → chk die（VM 同形态）
                                                      // M5-3：错： 原样入错对象（前缀剥离不触及用户串）＋rethrow 链
    native_matches_vm("尝试 { 错：【原生运行时：假】 } 接住 (e) { 文本：e }");
    native_matches_vm("尝试 { 尝试 { 错：【x】 } 接住 (e) { 错：e } } 接住 (f) { 文本：f }");
    native_diag("文本：2 ^ 0.5", "指数须为整数"); // M7：非整指数显式 die（语义收窄）
    native_matches_vm("文本：2.0 ^ 3"); // M7：浮点底整指数实装（=8）
}

/// M5b 验收（施工状态灯）：bignum 升格族——升格差分（i64 边界加减乘 / 25! /
/// min÷−1 / min−1）、BIG 字面量与打印（顶层/模板槽/容器嵌套）、divmod 差分
/// （大÷大/÷小/负数 floor/商 0）、to_f64 混合浮点、判等与比较（big×big /
/// big×int / big×float 精确）、pow 升格（溢出/大底/大指数）、LoopStep 跨 MAX、
/// FuseBin Pow 接线。围栏翻转见 m2_diagnostics / m5_bigint_green。
#[test]
fn m5b_bigint_green() {
    // —— 升格差分（加减乘溢出）——
    native_matches_vm("文本：9223372036854775807 + 1");
    native_matches_vm("文本：0 - 9223372036854775807 - 2");
    native_matches_vm("文本：9223372036854775807 * 2");
    native_matches_vm("名 f = 1\n循环 i 从 1 到 25 { f *= i }\n文本：f"); // 25! 途中升格
    native_matches_vm("名 m = 0 - 9223372036854775807 - 1\n文本：m\n文本：0 - m\n文本：-m");
    // —— BIG 字面量 / 打印 / 模板槽 / 容器嵌套 ——
    native_matches_vm("文本：123456789012345678901234567890");
    native_matches_vm("名 a = 123456789012345678901234567890\n文本：a + 1\n文本：a * a");
    native_matches_vm("文本：【{2 ^ 100}】\n文本：[2 ^ 100, 【x】]\n文本：{【k】: 2 ^ 70}");
    // —— divmod 差分（floor 语义 / 多肢商 / 商 0 / 零）——
    native_matches_vm("文本：(2 ^ 100) // (2 ^ 70)\n文本：(2 ^ 100) % (2 ^ 70)");
    native_matches_vm(
        "文本：123456789012345678901234567890 // 987654321\n文本：123456789012345678901234567890 % 987654321",
    );
    native_matches_vm("文本：(0 - 2 ^ 100) // 7\n文本：(0 - 2 ^ 100) % 7");
    native_matches_vm("文本：(2 ^ 100) // (3 ^ 60)\n文本：(2 ^ 100) % (3 ^ 60)");
    native_matches_vm("文本：7 // (2 ^ 70)\n文本：7 % (2 ^ 70)");
    native_matches_vm("文本：0 // (2 ^ 70)\n文本：0 % (2 ^ 70)");
    // min ÷ −1（VM BigInt 精确 2^63——原 MIN÷−1 编译期拒绝的翻转）
    native_matches_vm("名 m = 0 - 9223372036854775807 - 1\n文本：m // (0 - 1)\n文本：m % (0 - 1)");
    // —— 真除与混合浮点（to_f64 路径）——
    native_matches_vm("文本：(2 ^ 100) / 3");
    native_matches_vm("文本：(2 ^ 100) + 0.5");
    native_matches_vm("文本：1e30 + 1");
    native_matches_vm("名 m = 0 - 9223372036854775807 - 1\n文本：m / (0 - 1)");
    // 除零序（VM 先查 y 后转换——BIG 被除数不得先死于转换）
    native_diag("文本：(2 ^ 100) / 0", "除以零");
    native_diag("文本：(2 ^ 100) // 0.0", "除以零");
    // —— 判等与比较 ——
    native_matches_vm(
        "文本：2 ^ 100 == 2 ^ 100\n文本：2 ^ 100 != 2 ^ 99\n文本：2 ^ 100 > 2 ^ 99\n文本：(0 - 2 ^ 100) < (0 - 2 ^ 99)",
    );
    native_matches_vm("文本：2 ^ 100 == 1\n文本：5 == 2 ^ 100");
    native_matches_vm("文本：2 ^ 63 == 9223372036854775808.0"); // big×float 整值精确 → true
    native_matches_vm("文本：2 ^ 100 == 1.2676506002282294e30\n文本：2 ^ 100 == 1.268e30");
    native_matches_vm("文本：(2 ^ 100) + (0 - 2 ^ 100) == 0"); // 对消零（norm 规范形）
    native_matches_vm("文本：(2 ^ 100) < 1e31\n文本：(2 ^ 100) < 1e30\n文本：(0 - 2 ^ 100) < 0.0");
    native_matches_vm("文本：含([2 ^ 100, 1], 2 ^ 100)\n文本：[2 ^ 70] == [2 ^ 70]");
    // 空 参与比较双查（M5b-3：b 侧漏网修）
    native_diag("文本：1 == 空", "空 不能参与比较");
    native_diag("文本：空 < 1", "空 不能参与比较");
    // —— pow：升格 / 大底 / 大指数 / 守卫 ——
    native_matches_vm("文本：(2 ^ 62) ^ 3"); // 中间平方溢出 → 升格重算
    native_matches_vm("文本：(2 ^ 70) ^ 2");
    native_matches_vm("文本：(0 - 2 ^ 33) ^ 3"); // 负大底奇次
    native_matches_vm("文本：1 ^ 18446744073709551616"); // 特例先于指数域（VM 同序）
    native_matches_vm("文本：0 ^ 18446744073709551616");
    native_diag("文本：2 ^ 18446744073709551616", "指数过大"); // 指数 ≥ 2^64（BIG 字面量）
    native_diag("文本：(2 ^ 70) ^ 40000000", "结果过大"); // big 底 est
    native_diag("文本：2 ^ 9223372036854775807", "结果过大"); // est 128 位积（M5b-2 暗伤修）
                                                              // —— LoopStep：跨 MAX 升格 / BIG 字面量界 / BIG 起步 ——
    native_matches_vm("循环 i 从 9223372036854775806 到 9223372036854775809 { 文本：i }");
    native_matches_vm(
        "名 s = 0\n循环 i 从 9223372036854775806 到 9223372036854775808 { s += 1 }\n文本：s",
    );
    native_matches_vm(
        "循环 i 从 1180591620717411303424 到 1180591620717411303426 { 文本：i % 10 }",
    );
    // —— FuseBin 接线（BIG 复合赋值 / Pow 双名字形）——
    native_matches_vm("名 x = 2 ^ 70\nx += 1\nx *= 3\n文本：x");
    native_matches_vm("名 m = 2\n名 e = 10\nm ^= e\n文本：m");
}

/// objdump 覆盖 M3 新指令形：call *%r11（FF /2）全解码
#[test]
fn m3_objdump_indirect_call() {
    let n = compile_src(concat!(
        "函数 造() {\n",
        "  名 n = 0\n",
        "  结果 函数() { n += 1 结果 n }\n",
        "}\n",
        "名 a = 造()\n",
        "文本：a()\n",
    ));
    let insns = disasm_code(&n);
    assert!(
        insns.iter().any(|i| i.contains("call") && i.contains("*")),
        "应含间接调用形（call *%r11），实得尾 10 条：{:?}",
        &insns[insns.len().saturating_sub(10)..]
    );
}

/// 诊断路径：除零/溢出/严格条件/重定义/未定义（形态与 VM 同源：诊断 + 非零退出）
#[test]
fn m2_diagnostics() {
    native_diag("文本：1/0", "除以零");
    native_diag("文本：1//0", "除以零");
    native_diag("文本：1%0", "除以零");
    // M5b 升格翻转：i64 溢出族原为显式诊断，今与 VM 对拍（BigInt 域）
    native_matches_vm("文本：9223372036854775807 + 1");
    native_matches_vm("名 m = 0 - 9223372036854775807 - 1\n文本：m - 1");
    native_matches_vm("文本：9223372036854775807 * 2");
    native_diag("文本：1e300 * 1e300", "浮点结果溢出");
    native_diag("如果 1 {\n  文本：1\n}", "真假值");
    native_diag("名 a = 1\n名 a = 2", "已定义");
    native_diag("x = 1", "未定义");
    // M9a 升格翻转：浮点取余原为 M2 缓付显式诊断，今与 VM 对拍（rt_fmod 实装）
    native_matches_vm("文本：1.5 % 1");
}

/// M3 行为围栏：函数族调用图形态矩阵（2026-10-25 二分定位标签冲突时建立；
/// M3 收官定影时并入数值自递归/两函数可区分用例，撤 zz_ 调试仪器）
/// 覆盖：布尔返回 / if+== / 自递归布尔基例 / 数值自递归 / 两函数可区分 /
/// 单向前后向边 / 双向互递归 / 第二函数入口 / 死前向边
#[test]
fn m3_call_graph_forms() {
    // 1 纯布尔返回
    native_matches_vm("函数 bv() { 结果 true }\n文本：bv()");
    // 2 if + ==（单层、带参）
    native_matches_vm("函数 e0(n) { 如果 n == 0 { 结果 真 } 结果 假 }\n文本：e0(1)\n文本：e0(0)");
    // 3 自递归 + 布尔基例
    native_matches_vm("函数 g(n) { 如果 n == 0 { 结果 false } 结果 g(n - 1) }\n文本：g(1)");
    // 4 数值自递归（阶乘——返回值经运算回传）
    native_matches_vm(
        "函数 阶乘(n) { 如果 n <= 1 { 结果 1 } 结果 n * 阶乘(n - 1) }\n文本：阶乘(4)",
    );
    // 5 两顶层函数可区分（同形不同体，返回值不串门）
    native_matches_vm("函数 a(n) { 结果 111 }\n函数 b(n) { 结果 222 }\n文本：a(0)\n文本：b(0)");
    // 6 单向：被调方是带 if 的更早函数
    native_matches_vm("函数 p(n) { 如果 n == 0 { 结果 false } 结果 q(n - 1) }\n函数 q(n) { 如果 n == 0 { 结果 true } 结果 999 }\n文本：p(1)");
    // 7 前向边：先定义者调后定义者（标签 pid 前缀修复后回归）
    native_matches_vm("函数 p2(n) { 如果 n == 0 { 结果 false } 结果 q2(n - 1) }\n函数 q2(n) { 如果 n == 0 { 结果 true } 结果 p2(n - 1) }\n文本：q2(1)");
    // 8 第二函数入口 + if + 反向调用（无前向边）
    native_matches_vm("函数 a6(n) { 结果 n + 1 }\n函数 b6(n) { 如果 n == 0 { 结果 true } 结果 a6(n) }\n文本：b6(0)\n文本：b6(1)");
    // 9 前向边存在但完全不执行——纯布局试验
    native_matches_vm("函数 p7(n) { 如果 n == 0 { 结果 false } 结果 q7(n - 1) }\n函数 q7(n) { 如果 n == 0 { 结果 true } 结果 999 }\n文本：q7(0)\n文本：q7(1)");
}
/// M6 收编：X08 负数整除取余／X09 乘方与链式比较——题面逐字三向
///（原生模拟器 == VM == 题集意向；Guido 除法族/右结合/链式比较的语义差分
/// 早已覆盖于 m2/m5a，此补题面逐字收编）。
#[test]
fn m6_x08_x09_enrolled() {
    const IDS: [&str; 2] = ["X08", "X09"];
    let cases: Vec<_> = extract_cases()
        .into_iter()
        .filter(|c| IDS.contains(&c.id.as_str()))
        .collect();
    assert_eq!(cases.len(), 2, "题集应含 X08/X09");
    for c in &cases {
        let n = compile_src(&c.program);
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "{}：退出码", c.id);
        assert!(
            out2.is_empty(),
            "{}：不应有诊断，实得 {:?}",
            c.id,
            String::from_utf8_lossy(&out2)
        );
        let want_vm = vm_output(&common::sandbox_io(
            &c.program,
            "native",
            &["梦.txt", "梦.bin", "梦2.bin", "梦3.bin"],
        ));
        let mut want_nl = want_vm.clone();
        if !want_nl.is_empty() {
            want_nl.push(b'\n');
        }
        assert_eq!(out1, want_nl, "{}：原生 != VM", c.id);
        assert_eq!(
            String::from_utf8_lossy(&out1[..out1.len() - 1]),
            c.expected,
            "{}：原生 != 意向",
            c.id
        );
    }
}

/// M6 收编：X02 双胞胎文件原生形态——Q026 左/右栏（中/英）各自编译为 ELF，
/// 模拟器执行输出逐字一致（D008 双语的 M6 验收项；VM 层由 tiku english_twin 裁决）。
#[test]
fn m6_x02_native_twin() {
    let cases = extract_cases();
    let q026 = cases
        .iter()
        .find(|c| c.id == "Q026")
        .expect("题集应含 Q026");
    let right: Vec<String> = q026
        .program_raw
        .lines()
        .map(right_col_native)
        .filter(|l| !l.trim().is_empty())
        .collect();
    let en = right.join("\n");
    assert!(en.contains("loop"), "右栏应为英文形态：{}", en);
    let nl = compile_src(&q026.program);
    let ne = compile_src(&en);
    let (o1, e1, c1) = run_emu(&nl.img);
    let (o2, e2, c2) = run_emu(&ne.img);
    assert_eq!(c1, 0);
    assert_eq!(c2, 0);
    assert!(e1.is_empty() && e2.is_empty());
    assert_eq!(o1, o2, "X02 原生双胞胎：中文形态 != 英文形态");
    assert_eq!(
        String::from_utf8_lossy(&o1[..o1.len() - 1]),
        q026.expected,
        "X02 原生 != 意向"
    );
}

/// 右栏提取（≥2 空格栏界之后；与 tiku.rs 的 right_col 同律——集成测试 crate
/// 各自独立，公共件不便就放本地）
fn right_col_native(line: &str) -> String {
    let t = line.trim_end();
    let bytes = t.as_bytes();
    let mut start = 0;
    while start < bytes.len() && bytes[start] == b' ' {
        start += 1;
    }
    let mut i = start;
    while i + 1 < bytes.len() {
        if bytes[i] == b' ' && bytes[i + 1] == b' ' && i > start {
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            return t[j..].trim().to_string();
        }
        i += 1;
    }
    t.trim().to_string()
}
/// M6 收编：Q082 听见参数／Q083 标准输入——外部环境题的三方裁决形态：
/// 原生模拟器（预置 argv/stdin）== VM 子进程（真实传参/管道）== 题集意向。
/// （tiku 白名单不收此二题：VM/树进程内 argv/stdin 不可控；VM 侧以子进程形态代表，
/// 题面程序逐字抽自《梦码题集.md》单一事实源。）
#[test]
fn m6_q082_q083_enrolled() {
    let cases = extract_cases();
    let q082 = cases
        .iter()
        .find(|c| c.id == "Q082")
        .expect("题集应含 Q082");
    let q083 = cases
        .iter()
        .find(|c| c.id == "Q083")
        .expect("题集应含 Q083");
    // —— Q082：模拟器预置 argv（我/的/梦）== 意向 ——
    {
        let n = compile_src(&q082.program);
        let mut e = Emu::new(&n.img).unwrap();
        e.argv = vec!["p.elf".into(), "我".into(), "的".into(), "梦".into()];
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(e.exit, 0, "Q082：模拟器退出码");
        assert_eq!(
            e.out1,
            format!("{}\n", q082.expected).as_bytes(),
            "Q082：模拟器 != 意向"
        );
    }
    // —— Q082：VM 子进程真实传参（set_args_base(2) 跳过解释器与脚本路径）——
    std::fs::create_dir_all("build/wsl/real").unwrap();
    std::fs::write("build/wsl/real/q082.tsnow", &q082.program).unwrap();
    {
        let vo = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg("build/wsl/real/q082.tsnow")
            .args(["我", "的", "梦"])
            .output()
            .expect("Q082 VM 子进程");
        assert!(
            vo.status.success(),
            "Q082 VM 退出码：{:?}（{:?}）",
            vo.status,
            String::from_utf8_lossy(&vo.stderr)
        );
        assert_eq!(
            vo.stdout,
            format!("{}\n", q082.expected).as_bytes(),
            "Q082：VM 子进程 != 意向"
        );
    }
    // —— Q083：模拟器预置 stdin（你好）== 意向 ——
    {
        let n = compile_src(&q083.program);
        let mut e = Emu::new(&n.img).unwrap();
        e.stdin_buf = "你好\n".to_string().into_bytes();
        e.run().unwrap();
        assert_eq!(e.exit, 0, "Q083：模拟器退出码");
        assert_eq!(
            e.out1,
            format!("{}\n", q083.expected).as_bytes(),
            "Q083：模拟器 != 意向"
        );
    }
    // —— Q083：VM 子进程 stdin 管道 ——
    std::fs::write("build/wsl/real/q083.tsnow", &q083.program).unwrap();
    {
        use std::io::Write;
        let mut ch = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg("build/wsl/real/q083.tsnow")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("Q083 VM 子进程");
        ch.stdin
            .as_mut()
            .unwrap()
            .write_all("你好\n".as_bytes())
            .unwrap();
        let vo = ch.wait_with_output().unwrap();
        assert!(
            vo.status.success(),
            "Q083 VM 退出码：{:?}（{:?}）",
            vo.status,
            String::from_utf8_lossy(&vo.stderr)
        );
        assert_eq!(
            vo.stdout,
            format!("{}\n", q083.expected).as_bytes(),
            "Q083：VM 子进程 != 意向"
        );
    }
}
/// M6 总验收：189 题归属矩阵——题集每一题都必须有裁决形态，漏一即红。
/// 形态七类：白名单逐字（117，tiku_stage1 VM/树==意向；原生经各里程碑围栏）
/// ／外部环境三方（Q082/Q083：模拟器+VM 子进程+真机==意向，本文件 m6_q082_q083；
/// D258 补遗四题 Q085/Q086/E12/E14 同形态——本文件 m6_d258_external_enrolled＋phase4_real real_d258_*）
/// ／双胞胎双语（X02：tiku english_twin VM 层＋m6_x02_native_twin 原生层）
/// ／词法诊断专项（X03/X05/X11：三后端共享同一 lexer/parser 前端，
/// 由 tiku 的 x03_confusable/audit_fixes/m1m2_guards 与 native m2_diagnostics 裁决）
/// ／基准（Y01/Y02 原生对照已回填题集基准栏；Y03 题集口径无原生位、
/// Y04 原生唯一引用原地拼接未实装（rt_str_cat 恒 bump 新分配）——两项豁免记账；
/// D182：三题的**确定性结果**已由 d182_bench_chapter_deterministic_values 钉死）
/// ／留白（Q099 永久留白，题集自声明）
/// ／内联库专项（U01–U11：tiku u_chapter_semantics 逐题执行（D123 收编，伴随
///   文件物化＋意向逐题钉死）＋regressions d096_lib_semantics＋phase5
///   d096_lib_inline_twin＋retire_u_chapter_recipe 配方 corpus 裁决）
/// ／库例引证（D334：L 章 60 题（L01–L60，随库例增删动态）——tiku l_chapter_semantics 树/VM 双后端子进程裁决，
///   条数与库例双向对账由 regressions::tiku_lib_layers 承担；题号动态收集，
///   不钉易腐清单）。
/// 题号全集直抓题集 `### ` 标题（extract_cases 只抽有意向块者，Y 章/留白不入列）。
/// D182：X04/X06 原列于 LEXICAL，但其裁决形态**是白名单**（tiku_stage1 逐字），
/// 双重归属致矩阵不可对账（组内 24 vs 非白名单 22）——故移出 LEXICAL，
/// 各组互斥且恰覆盖非白名单全集（下方自洽自检）。
#[test]
fn m6_final_acceptance() {
    const EXTERNAL: [&str; 11] = ["Q082", "Q083", "E05", "E07", "U12", "E08", "E09", "Q085", "Q086", "E12", "E14"];
    const TWIN: [&str; 1] = ["X02"];
    const LEXICAL: [&str; 3] = ["X03", "X05", "X11"];
    const BENCH: [&str; 4] = ["Y01", "Y02", "Y03", "Y04"];
    const BLANK: [&str; 1] = ["Q099"];
    const LIB: [&str; 11] = [
        "U01", "U02", "U03", "U04", "U05", "U06", "U07", "U08", "U09", "U10", "U11",
    ];

    let md = std::fs::read_to_string("梦码题集.md").expect("读题集");
    let mut ids: Vec<String> = vec![];
    for l in md.lines() {
        if let Some(rest) = l.strip_prefix("### ") {
            let id: String = rest
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric())
                .collect();
            if !id.is_empty()
                && (id.starts_with('Q')
                    || id.starts_with('X')
                    || id.starts_with('Y')
                    || id.starts_with('S')
                    || id.starts_with('T')
                    || id.starts_with('V')
                    || id.starts_with('W')
                    || id.starts_with('F')
                    || id.starts_with('E')
                    || id.starts_with('U')
                    || id.starts_with('A')
                    || id.starts_with('L'))
            {
                ids.push(id);
            }
        }
    }
    assert_eq!(
        ids.len(),
        211,
        "题集题数变动——归属矩阵须同步（实测 {}）",
        ids.len()
    );
    // D290：题号唯一性——曾无查重（重复 ID 可让一题在专项形态中被顶掉而
    // 148/117 计数不变）；此锚与 extract_cases 的逐题执行互补
    let mut uniq = std::collections::HashSet::new();
    for id in &ids {
        assert!(uniq.insert(id.clone()), "题号重复：{id}");
    }
    let mut n_wl = 0;
    for id in &ids {
        let id = id.as_str();
        if common::WHITELIST.contains(&id) {
            n_wl += 1;
            continue;
        }
        let covered = EXTERNAL.contains(&id)
            || TWIN.contains(&id)
            || LEXICAL.contains(&id)
            || BENCH.contains(&id)
            || BLANK.contains(&id)
            || LIB.contains(&id)
            || id.starts_with('L');
        assert!(covered, "{} 无裁决形态归属——M6 验收矩阵漏题", id);
    }
    assert_eq!(n_wl, common::WHITELIST.len(), "白名单题号与题集实际不符");
    // D182：矩阵**自洽**自检——各专项形态集合互斥（不重）＋不含题集外的陈旧条目
    // ＋恰覆盖非白名单全集（此前只查「非白名单题都被某组收着」，组的陈旧条目与
    // 重叠皆无人发现——矩阵本身不可对账）。
    // D334：第 L 章题号动态收集（库例增删即自动跟随，不钉易腐清单）。
    let libex: Vec<&str> = ids
        .iter()
        .filter(|id| id.starts_with('L'))
        .map(|s| s.as_str())
        .collect();
    let groups: Vec<(&str, &[&str])> = vec![
        ("EXTERNAL", &EXTERNAL),
        ("TWIN", &TWIN),
        ("LEXICAL", &LEXICAL),
        ("BENCH", &BENCH),
        ("BLANK", &BLANK),
        ("LIB", &LIB),
        ("LIBEX", &libex),
    ];
    let mut seen: Vec<&str> = vec![];
    for (name, g) in groups {
        for id in g {
            assert!(
                ids.iter().any(|x| x == id),
                "{} 的条目 {} 不在题集内（陈旧条目）",
                name,
                id
            );
            assert!(
                !seen.contains(id),
                "{} 的条目 {} 与前组重叠（一题两形态）",
                name,
                id
            );
            seen.push(id);
        }
    }
    let non_wl = ids
        .iter()
        .filter(|id| !common::WHITELIST.contains(&id.as_str()))
        .count();
    assert_eq!(
        seen.len(),
        non_wl,
        "专项形态集合须恰覆盖非白名单题（组内 {} vs 非白名单 {}）",
        seen.len(),
        non_wl
    );
}

/// D258 补遗四题（EXTERNAL）的三方裁决形态：模拟器（预置 stdin／stderr 分流／vfs links／
/// 子映像替身）== VM 子进程（宿主可测面）== 题集意向；E12/E14 的宿主面不可测（Windows
/// 无特权建链／无 exec 家族），其真机面见 phase4_real real_d258_symlink_spec／real_d258_exit_spec。
/// 取证：Python doctest「Output to stdout is captured, but not output to stderr」——stderr 面
/// 必须单独钉（题集错流意向行）；Go Example「Output:」只比 stdout（题集意向围栏只钉结果面）。
#[test]
fn m6_d258_external_enrolled() {
    let cases = extract_cases();
    let get = |id: &str| {
        cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("题集应含 {}", id))
    };
    let nl = |s: &str| format!("{}\n", s);
    let stderr_want: &[u8] = "甲\n乙警告：温度偏高（第 7 行）\n".as_bytes();
    // —— Q085：模拟器 stdin 预置 == 意向 ——
    {
        let c = get("Q085");
        let n = compile_src(&c.program);
        let mut e = Emu::new(&n.img).unwrap();
        e.stdin_buf = "甲\n乙\n".as_bytes().to_vec();
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(e.exit, 0, "Q085：模拟器退出码 {}", String::from_utf8_lossy(&e.out2));
        assert_eq!(e.out1, nl(&c.expected).as_bytes(), "Q085：模拟器 != 意向");
    }
    // —— Q086：模拟器 stdout/stderr 分流（写错流 不补换行、警告 定形自带换行）——
    {
        let c = get("Q086");
        let n = compile_src(&c.program);
        let mut e = Emu::new(&n.img).unwrap();
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(e.exit, 0, "Q086：模拟器退出码");
        assert_eq!(e.out1, nl(&c.expected).as_bytes(), "Q086：模拟器 stdout != 意向");
        assert_eq!(e.out2, stderr_want, "Q086：模拟器 stderr != 错流意向");
    }
    // —— E12：模拟器 VFS links 预置（相对链／断链）——
    {
        let c = get("E12");
        let n = compile_src(&c.program);
        let mut e = Emu::new(&n.img).unwrap();
        e.vfs
            .insert("d258/目标.txt".into(), b"hello".to_vec());
        e.dirs.insert("d258".into());
        e.links.insert("d258/链接".into(), "目标.txt".into());
        e.links.insert("d258/断链".into(), "不存在".into());
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(e.exit, 0, "E12：模拟器退出码 {}", String::from_utf8_lossy(&e.out2));
        assert_eq!(e.out1, nl(&c.expected).as_bytes(), "E12：模拟器 != 意向");
    }
    // —— E14：模拟器嵌套 exec（/bin/busybox 以子 ELF 映像替身——echo 输出同形）——
    {
        let c = get("E14");
        let child = compile_src("文本：【替换后】");
        let n = compile_src(&c.program);
        let mut e = Emu::new(&n.img).unwrap();
        // emu 键＝join_norm 剥前导斜杠形（vcwd 注："" cwd 时绝对名与裸名同键）
        e.vfs.insert("bin/busybox".into(), child.img);
        e.exe.insert("bin/busybox".into());
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(e.exit, 0, "E14：模拟器退出码 {}", String::from_utf8_lossy(&e.out2));
        assert_eq!(
            e.out1,
            nl(&c.expected).as_bytes(),
            "E14：模拟器 != 意向（续行不得执行）"
        );
        assert!(
            !String::from_utf8_lossy(&e.out1).contains("不可达"),
            "E14：出口 后续行不得执行"
        );
    }
    // —— VM 子进程（宿主可测面：Q085 stdin 管道／Q086 stdout＋stderr 分流）——
    std::fs::create_dir_all("build/wsl/real").unwrap();
    {
        let c = get("Q085");
        std::fs::write("build/wsl/real/q085.tsnow", &c.program).unwrap();
        use std::io::Write;
        let mut ch = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg("build/wsl/real/q085.tsnow")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("Q085 VM 子进程");
        ch.stdin
            .as_mut()
            .unwrap()
            .write_all("甲\n乙\n".as_bytes())
            .unwrap();
        let vo = ch.wait_with_output().unwrap();
        assert!(
            vo.status.success(),
            "Q085 VM 退出码：{:?}（{:?}）",
            vo.status,
            String::from_utf8_lossy(&vo.stderr)
        );
        assert_eq!(vo.stdout, nl(&c.expected).as_bytes(), "Q085：VM 子进程 != 意向");
    }
    {
        let c = get("Q086");
        std::fs::write("build/wsl/real/q086.tsnow", &c.program).unwrap();
        let vo = std::process::Command::new(env!("CARGO_BIN_EXE_tansnow"))
            .arg("build/wsl/real/q086.tsnow")
            .output()
            .expect("Q086 VM 子进程");
        assert!(
            vo.status.success(),
            "Q086 VM 退出码：{:?}（{:?}）",
            vo.status,
            String::from_utf8_lossy(&vo.stderr)
        );
        assert_eq!(
            vo.stdout,
            nl(&c.expected).as_bytes(),
            "Q086：VM 子进程 stdout != 意向"
        );
        assert_eq!(vo.stderr, stderr_want, "Q086：VM 子进程 stderr != 错流意向");
    }
}
/// M7：浮点乘方实装（三端统一 f64 二进制快速幂——VM 的 powf 与原生 rt_powf_int
/// 同一算法同序，天然逐位一致；自举后无 libm 依赖，清偿 M5a「浮点围栏」台账）。
/// 语义收窄（0.x 台账 D044）：非整值浮点指数 / 超 u64 巨指数 → 显式 die。
#[test]
fn m7_powf_enrolled() {
    // —— 负指数（Int^Int → f64 倒数）——
    native_matches_vm("文本：2 ^ -1");
    native_matches_vm("文本：2 ^ -3");
    native_matches_vm("文本：(0 - 2) ^ -1");
    native_matches_vm("文本：(0 - 2) ^ -3");
    native_matches_vm("文本：3 ^ -2");
    native_matches_vm("文本：1 ^ -100");
    native_matches_vm("文本：(0 - 1) ^ -101");
    native_matches_vm("文本：(0 - 1) ^ -100");
    // —— 负 BIG 指数（外审修复）：|exp| ≤ 2^63 照算 f64 倒数（VM 同判），超界才 die ——
    native_matches_vm("文本：4 ^ 文转数(【-2】)");
    native_matches_vm("文本：2 ^ (0 - 9223372036854775808)");
    native_matches_vm("文本：1 ^ (0 - 9223372036854775808)");
    native_matches_vm("文本：(0 - 1) ^ (0 - 9223372036854775807)");
    native_diag("文本：0 ^ (0 - 9223372036854775808)", "浮点结果溢出");
    native_diag("文本：2 ^ (0 - 9223372036854775809)", "指数过大");
    // —— 浮点底整指数（Float^Int）——
    native_matches_vm("文本：2.5 ^ 2");
    native_matches_vm("文本：2.5 ^ -2");
    native_matches_vm("文本：2.0 ^ 3");
    native_matches_vm("文本：0.5 ^ 2");
    native_matches_vm("文本：(0 - 1.5) ^ 3");
    native_matches_vm("文本：2.5 ^ 0");
    // —— Int^Float 整值 ——
    native_matches_vm("文本：2 ^ 3.0");
    native_matches_vm("文本：2 ^ -3.0");
    native_matches_vm("文本：10 ^ 6.0");
    // —— Float^Float 整值 ——
    native_matches_vm("文本：2.5 ^ 2.0");
    native_matches_vm("文本：0.5 ^ -1.0");
    // —— 边界：0 底负指数 → inf → chk 溢出 die（VM powf 同形态）——
    native_diag("文本：0.0 ^ -1", "浮点结果溢出");
    native_diag("文本：0 ^ -1", "浮点结果溢出");
    // —— 巨指数收窄：|exp| 超 u64 → 指数过大（VM/原生同文案）——
    native_diag("文本：2 ^ -18446744073709551616", "指数过大");
    native_diag("文本：2 ^ 18446744073709551616", "指数过大");
    // —— 语义收窄：非整值浮点指数显式 die ——
    native_diag("文本：2 ^ 0.5", "指数须为整数");
    native_diag("文本：2.5 ^ 0.5", "指数须为整数");
    native_diag("文本：4.0 ^ 0.5", "指数须为整数");
}

/// D393：负指数乘方的次正规域——x86 rt_powf_neg＋选择器负臂（pwf_ng），三入口
/// rt_pow／rt_pow_b／rt_pow_eb 与 FuseBin 同汇。修前各处「全幅幂＋倒数」：底的 |e|
/// 次幂先上溢成 inf、倒数得 0，`2.0 ^ -1074` 这类本可表示的次正规结果被静默归零
/// （VM 同病——三端同批修）。钉值面＝Python 对拍值的最短往返字面（独立数据面）：
/// 2.0**-1074 == 5e-324、10.0**-310 == 1e-310、7.0**-382 == 1.5e-323；
/// 半指数也上溢 ⟹ 0（(2^64+1)**-17、1e300**-3）。指数幅值上界 2^63 一步到位
/// （曾拟的「上溢即递归拆半」在 `2 ^ -9223372036854775808` 裂成指数多个叶子，
/// 模拟器燃料耗尽——m7_powf_enrolled 当场红）。
#[test]
fn d393_pow_neg_subnormal_native() {
    let zeros = |n: usize| "0".repeat(n);
    // —— 钉值面：Int 底／Float 底／负底奇偶／半格 ties-to-even／BIG 底上溢归零 ——
    let src = "文本：2.0 ^ -1074
文本：2.0 ^ -1073
文本：-2.0 ^ -1073
文本：10.0 ^ -310
文本：7.0 ^ -382
文本：2.0 ^ -1075
文本：18446744073709551617 ^ -17
文本：1e300 ^ -3
文本：2 ^ -1074
文本：(2.0 ^ -1074) > 0
文本：(2.0 ^ -1073) == (2.0 ^ -1074) * 2
文本：(10.0 ^ -310) == 1e-310
文本：9007199254740993 ^ -21 == 2.0 ^ -1113";
    let want = format!(
        "0.{}5\n0.{}1\n-0.{}1\n0.{}1\n0.{}15\n0\n0\n0\n0.{}5\ntrue\ntrue\ntrue\ntrue",
        zeros(323),
        zeros(322),
        zeros(322),
        zeros(309),
        zeros(322),
        zeros(323)
    );
    assert_eq!(
        String::from_utf8(vm_output(src)).unwrap(),
        want,
        "VM 基线（Python 对拍值）"
    );
    native_matches_vm(src);
    // —— 三端对拍面：非 2 的幂底、BIG 底（rt_pow_b）、BIG 指数（rt_pow_eb／pwf_bb）、FuseBin ——
    native_matches_vm(
        "名 b = 23058430092136939520
文本：b ^ -16
文本：b ^ -17
文本：1.5 ^ -1800
文本：-1.5 ^ -1801
文本：1.1 ^ -2000 == 3.0 ^ -2000
文本：1.0 ^ (0 - 9223372036854775808)
文本：2.0 ^ (0 - 9223372036854775808) == 0
文本：-2.0 ^ (0 - 9223372036854775807) == 0
名 x = 2.0
x ^= -1074
文本：x == 2.0 ^ -1074
名 y = 3
y ^= -2000
文本：y == 3.0 ^ -2000",
    );
}

/// D396：浮点取余 `%` 结果为 ±0 时符号随**除数**（CPython `float_rem` 的 `copysign(0, wx)`；
/// 修前随 IEEE fmod 的被除数）。语言层观测口＝定点格式化内置 `保留(数, 位)`（负零带 `-`；
/// 打印与 JSON 编码把 ±0 归一为「0」，比较对 ±0 同判）。VM 基线先对 Python 对拍值（独立
/// 数据面）；原生逐字对拍（`%` 由 rt_fmod 原生产出，经模拟器的内置桥接送 `保留`）。
#[test]
fn d396_float_mod_zero_sign_native() {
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
    assert_eq!(
        String::from_utf8(vm_output(src)).unwrap(),
        want,
        "VM 基线（Python 对拍值）"
    );
    native_matches_vm(src);
}

/// D397：映像内 bump 槽地址——`_start` 的「movabs rax,Bump／movabs rcx,HeapStart／
/// add [rax],rcx」是全映像唯一的 `48 B8 imm64 | 48 B9 imm64 | 48 01 08` 形。
fn bump_slot_addr(img: &[u8]) -> u64 {
    let mut hits = vec![];
    for i in 0..img.len().saturating_sub(23) {
        if img[i] == 0x48
            && img[i + 1] == 0xB8
            && img[i + 10] == 0x48
            && img[i + 11] == 0xB9
            && img[i + 20] == 0x48
            && img[i + 21] == 0x01
            && img[i + 22] == 0x08
        {
            hits.push(ld64(img, i + 2));
        }
    }
    assert_eq!(hits.len(), 1, "bump 槽地址形须唯一：{:x?}", hits);
    hits[0]
}

/// D397：程序跑完后的 bump 槽值（＝累计净分配的末端）。
fn final_bump(src: &str) -> u64 {
    let n = compile_src(src);
    let slot = bump_slot_addr(&n.img);
    let mut e = Emu::new(&n.img).unwrap_or_else(|e| panic!("映像装载失败：{}", e.0));
    let r = e.run();
    assert!(r.is_ok(), "模拟执行失败：{:?}（rip={:#x}）", r, e.rip);
    assert_eq!(e.exit, 0, "exit={} out2={}", e.exit, String::from_utf8_lossy(&e.out2));
    ld64(&e.mem, (slot - 0x400000) as usize)
}

/// D397：原生深相等与 VM `ops::deep_eq` 同构的迭代机（显式栈后进先出＋全局已访对＋
/// 同引用短路＋作用域 bump 块）。修前为递归＋祖先链：①共享菱形 DAG 指数展开（两棵
/// 「每层两个同一子节点」的 DAG 相比，VM 毫秒级、原生分钟级未竟）；②先下潜后判同级
/// 标量——`[深1002链,1]==[深1002链',2]` VM 得假、原生报「比较过深」；③「含」的元素
/// 比较深度偏一。
#[test]
fn d397_deep_eq_isomorphic_native() {
    // ① 顺序同构：同级标量先判，不等即假（栈中更深的待办不再弹出）
    native_matches_vm("名 x = 1\n循环 i 从 1 到 1002 { x = [x] }\n名 y = 1\n循环 i 从 1 到 1002 { y = [y] }\n文本：[x, 1] == [y, 2]\n文本：[1, x] == [2, y]\n文本：[[x], 1] == [[y], 2]\n文本：[x, 1] != [y, 2]");
    // ② 走到底才报深：并列元素相等 → 弹出深度 1000 的条目 → D102 诊断（与 VM 逐字）
    native_diag("名 x = 1\n循环 i 从 1 到 1002 { x = [x] }\n名 y = 1\n循环 i 从 1 到 1002 { y = [y] }\n文本：[x, 1] == [y, 1]", "比较过深（上限 1000 层）");
    // ③ 共享菱形 DAG 线性（每棵 DAG 每层「两个同一子节点」——递归版 2^24 次比较）
    native_matches_vm("名 L = [1]\n循环 i 从 1 到 24 { L = [L, L] }\n名 R = [1]\n循环 i 从 1 到 24 { R = [R, R] }\n文本：L == R\n名 R2 = [1]\n循环 i 从 1 到 24 { R2 = [R2, R2] }\n文本：L == R2\n文本：[L, 1] == [R, 2]\n名 R3 = [1]\n循环 i 从 1 到 24 { R3 = [R3, [R3, 0]] }\n文本：L == R3");
    // ④ 环对（D102）：自含环相比等；叶不同不等；互含环
    native_matches_vm("名 a = []\n追加(a, a)\n名 b = []\n追加(b, b)\n文本：a == b\n名 c = [1]\n追加(c, c)\n名 d = [1]\n追加(d, d)\n文本：c == d\n名 e = [2]\n追加(e, e)\n文本：c == e\n文本：[a, c] == [b, d]\n名 p = []\n名 q = []\n追加(p, q)\n追加(q, p)\n追加(q, 1)\n文本：p == q");
    // ⑤ 字典：与序无关、嵌套、键集不同
    native_matches_vm("名 p = {【a】: [1, [2, 3]], 【b】: 3}\n名 q = {【b】: 3, 【a】: [1, [2, 3]]}\n文本：p == q\n名 r = {【a】: [1, [2, 4]], 【b】: 3}\n文本：p == r\n名 s = {【a】: [1, [2, 3]]}\n文本：p == s\n文本：{【a】: 1} == {【b】: 1}\n文本：{} == {}");
    // ⑥ 同引用短路与混合类：别名不展开；数组对字典按标量臂不等
    native_matches_vm("名 t = [1, [2]]\n名 u = [t, t]\n文本：u == [t, t]\n文本：[1, [2]] == [1, {【k】: 2}]\n文本：[] == []\n文本：[[]] == [[]]\n文本：[[1], [2]] == [[1], [2]]");
    // ⑦ 「含」走 rt_val_eq（每个元素各起一次深比较、深度 0 起）：环含／深链含
    native_matches_vm("名 c = [1]\n追加(c, c)\n名 d = [1]\n追加(d, d)\n文本：含([c], d)\n文本：含([c], 5)\n文本：含([5], c)\n名 x = 1\n循环 i 从 1 到 900 { x = [x] }\n名 y = 1\n循环 i 从 1 到 900 { y = [y] }\n文本：含([x, 7], y)");
    native_matches_vm("文本：含([1.0, 2], 1)\n文本：含([1, 2], 1.0)\n文本：含([【a】, 【b】], 【a】)\n文本：含([1.5], 1)");
    // ⑧ 零净分配：作用域 bump 块回滚——除「比较」外逐语句相同的两个程序，跑完的 bump 槽逐字节同
    let build = "名 L = [1]\n循环 i 从 1 到 24 { L = [L, L] }\n名 R = [1]\n循环 i 从 1 到 24 { R = [R, R] }\n名 c = []\n追加(c, c)\n名 d = []\n追加(d, d)\n名 w = [L]\n名 k = 0\n";
    let used_src = format!(
        "{build}循环 i 从 1 到 200 {{\n  如果 L == R {{ k += 1 }}\n  如果 c == d {{ k += 1 }}\n  如果 含(w, R) {{ k += 1 }}\n}}\n文本：k\n"
    );
    native_matches_vm(&used_src);
    let base_src = format!("{build}循环 i 从 1 到 200 {{\n  k += 1\n  k += 1\n  k += 1\n}}\n文本：k\n");
    assert_eq!(
        final_bump(&used_src),
        final_bump(&base_src),
        "深比较须零净分配（栈与已访表随 bump 块回滚）"
    );
}

/// D394：浮点整除 `//` 走 rt_floordiv（CPython `_float_div_mod` 同构：fmod→商→
/// floor→半格吸附）。修前内联「真除＋floor」：`1.0 // 0.1` 的 x/y=10.000000000000002
/// 取整得 10（Python 9.0）、`4.2 // 0.1` 得 42（Python 41.0）。钉值面＝Python 对拍值
/// （独立数据面）；对拍面＝符号矩阵／混合整浮／次正规／巨商／`//=` 复合赋值；
/// 商上溢与 / 同判 die（D042）；rt_fmod 拆层后 `%` 面不回退。
#[test]
fn d394_float_floordiv_native() {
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
    let want = "9
-10
-10
9
41
6
2
3
-4
-4
3
1
2
-100000001
99999999
3
3";
    assert_eq!(
        String::from_utf8(vm_output(src)).unwrap(),
        want,
        "VM 基线（Python 对拍值）"
    );
    native_matches_vm(src);
    // —— 对拍面：复合赋值／巨商／边界量级／BIG×FLT／% 不回退 ——
    native_matches_vm(
        "名 y = 1.0
y //= 0.1
文本：y
名 z = 1.0
z //= 3
文本：z
名 w = -7.5
w //= 2.0
文本：w",
    );
    native_matches_vm(
        "文本：1e16 // 3.0
文本：(0 - 1e16) // 3.0
文本：2.2250738585072014e-308 // 1e-310
文本：1e308 // 1e308
文本：(0 - 1e308) // 1e308
文本：123.456 // 7.89
文本：(0 - 123.456) // 7.89
文本：1e23 // 1.0
文本：1.7976931348623157e308 // 2.0
文本：1e-300 // 3.0",
    );
    native_matches_vm(
        "名 a = 100000000000000000000
文本：a // 1.5
文本：1.5 // a
文本：1e20 // a
文本：a // 18446744073709551616
文本：(0 - a) // 1.5",
    );
    native_matches_vm(
        "文本：(0 - 7.5) % 2.0
文本：7.5 % (0 - 2.0)
文本：1e-323 % 5e-324
文本：7e-310 % 2e-310
文本：1e300 % 3.0",
    );
    // —— 商上溢：// 与 / 同判 die（D042）——rt_floordiv 原样出 inf，chk 即哨 ——
    native_diag("文本：1.0 // 5e-324", "浮点结果溢出");
    native_diag("文本：1e308 // 1e-308", "浮点结果溢出");
    native_diag("文本：(0 - 1e308) // 1e-308", "浮点结果溢出");
    native_diag("文本：3.0 % (1e308 // 1e-308)", "浮点结果溢出");
    // —— 除零同文（div0 前置查先于转换）——
    native_diag("文本：1.5 // 0.0", "除以零");
    native_diag("文本：1.5 // (0 - 0.0)", "除以零");
}

/// D395：整数真除按精确商半偶舍入——rt_big_shl／rt_div_exact＋选择器两处接线
/// （INT×INT：|值| ≤ 2^53 走内联 IEEE 除法快路，否则 rt_div_exact；浮点路径双方
/// 皆 INT/BIG 走 rt_div_exact，任一 FLT 仍先转浮点——Python 同判）。修前「先各自转
/// f64 再相除」：`9007199254740993 / 3` 得 3002399751580330.5（应 …331）、
/// `2^1100 / 2^1100` 先报数值过大。钉值面＝CPython `int / int` 对拍（独立数据面）。
#[test]
fn d395_int_true_div_native() {
    let src = "文本：9007199254740993 / 3
文本：7 / 3
文本：9007199254740993 / 1
文本：9007199254740995 / 1
名 p = 2 ^ 1100
文本：p / p
文本：(2 ^ 60) / (3 * (2 ^ 40))
名 q = 2 ^ 1074
文本：1 / q == 5e-324
文本：3 / (2 * q) == 1e-323
文本：5 / (2 * q) == 1e-323
文本：7 / (2 * q) == 2e-323
文本：1 / (2 * q) == 0
文本：(0 - 1) / q == -5e-324
文本：0 / (0 - 5) == 0
文本：(0 - 1) / 3 == (0 - 1.0) / 3
文本：18446744073709551617 / 3
文本：18446744073709551617 / 6
文本：3 / 18446744073709551617
文本：(0 - 9223372036854775807) / 3
名 big = 12345678901234567890123456789
文本：big / 10000000000000000000000000000
文本：big / 7
名 x = 9007199254740993
x /= 3
文本：x
文本：9007199254740993 / 3.0
文本：9223372036854775807 / 9007199254740992
文本：(2 ^ 53 + 1) / 3";
    let want = "3002399751580331
2.3333333333333335
9007199254740992
9007199254740996
1
349525.3333333333
true
true
true
true
true
true
true
true
6148914691236517000
3074457345618258400
0.00000000000000000016263032587282567
-3074457345618258400
1.2345678901234567
1763668414462081200000000000
3002399751580331
3002399751580330.5
1024
3002399751580331";
    assert_eq!(
        String::from_utf8(vm_output(src)).unwrap(),
        want,
        "VM 基线（CPython 对拍值）"
    );
    native_matches_vm(src);
    // —— 对拍面：BIG×INT／INT×BIG／负 BIG／2^63 界／除数 BIG 的慢路径 ——
    native_matches_vm(
        "名 b = 2 ^ 70
文本：b / 3
文本：3 / b
文本：(0 - b) / 7
文本：b / 9007199254740993
文本：9007199254740993 / b
名 c = 2 ^ 63
文本：c / c
文本：(0 - c) / 3
文本：c / 18446744073709551617
文本：-9223372036854775808 / 3
文本：-9223372036854775808 / -9223372036854775808
文本：1 / (2 ^ 53)
文本：(0 - 9007199254740993) / 2
文本：9007199254740992 / 9007199254740992",
    );
    // —— 上溢（恰 2^1024 与舍入进位同判）与除零同文 ——
    native_diag("文本：(2 ^ 1100) / (2 ^ 76)", "浮点结果溢出");
    native_diag("文本：(2 ^ 1024) / 1", "浮点结果溢出");
    native_diag("文本：((2 ^ 1024) - 1) / 1", "浮点结果溢出");
    native_matches_vm("文本：((2 ^ 1024) - (2 ^ 971)) / 1 == 1.7976931348623157e308"); // DBL_MAX 本身可表示
    native_diag("文本：9007199254740993 / 0", "除以零");
    native_diag("文本：(2 ^ 1075) / 0", "除以零");
    native_diag("文本：7 / (3 - 3)", "除以零");
}
/// M8 收官（浮点打印全域化）：fB 段 BigObj 通道实装——小端 k>142／大端 |k|>127
/// 全域 native == VM 逐字（fltspec::fmt_big_channel 孪生同构）；域内 u384 回归不变。
/// （在途期曾钉死 die 形态 9 条＋float_domain_diagnostic 的 1e-28——共 10 处翻转）
#[test]
fn m8_float_full_domain() {
    // —— 小端超窗（k>142，E = m×5^k）——
    for src in [
        "文本：1e-200",
        "文本：1e-300",
        "文本：1.5e-200",
        "文本：6e-28",  // 旧 domain_edges 域外点
        "文本：5e-324", // 次正规最小
        "文本：1e-310",
    ] {
        native_matches_vm(src);
    }
    // —— 大端超窗（|k|>127，E = m<<|k| 整值巨数）——
    for src in ["文本：1e300", "文本：1e60", "文本：1.7976931348623157e308"] {
        native_matches_vm(src);
    }
    // —— 域内回归钉死（u384 通道不受 M8 影响）——
    native_matches_vm("文本：9.3e18");
    native_matches_vm("文本：810553441865041.3");
}

/// D303：浮点最短打印全域边界——2 的幂非对称下界（前驱在低一阶 binade，
/// 下界为 1/4 ulp）与 u384 两字以上移位窗（2^-140 类）的机器码面围栏。
/// 宿主 fltspec 同批同律（d303_tests 全正规 2 的幂＋10 万随机 vs Rust Display）。
#[test]
fn d303_float_shortest_boundaries() {
    for src in [
        "文本：2.0 ^ 63",
        "文本：2.0 ^ 64",
        "文本：2.0 ^ 70",
        "文本：2.0 ^ (0 - 70)",
        "文本：2.0 ^ (0 - 140)",
        "文本：2.0 ^ (0 - 142)",
        "文本：2.0 ^ (0 - 143)",
        "文本：2.0 ^ (0 - 160)",
        "文本：2e-140",
        "文本：1e-300",
        "文本：5e-324",
        "文本：1.7976931348623157e308",
        "文本：1.7976931348623157e308 / 2",
    ] {
        native_matches_vm(src);
    }
    // 全部正规 2 的幂（指数 1..=2046）——下边界分支逐点过
    let mut pow2 = String::new();
    for e in 1u64..=0x7FE {
        pow2.push_str(&format!("文本：{:e}\n", f64::from_bits(e << 52)));
    }
    native_matches_vm(&pow2);
    // 每个 binade 首/末（含 2 的幂两侧邻域）与次正规两端——抽稀至 64 段
    let mut edges = String::new();
    for e in (1u64..=0x7FE).step_by(32) {
        let base = e << 52;
        for bits in [base | 1, base | ((1u64 << 52) - 1), (e - 1) << 52 | ((1u64 << 52) - 1)] {
            edges.push_str(&format!("文本：{:e}\n", f64::from_bits(bits)));
        }
    }
    edges.push_str("文本：5e-324\n文本：1e-323\n");
    native_matches_vm(&edges);
    // 全域随机（非有限滤除）——含 BigObj 通道与 u384 大位移窗
    let mut s = 0xD303_5EED_0BAD_F00Du64;
    let mut next = || {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        s
    };
    let mut rnd = String::new();
    let mut taken = 0usize;
    while taken < 300 {
        let f = f64::from_bits(next());
        if !f.is_finite() {
            continue;
        }
        rnd.push_str(&format!("文本：{:e}\n", f));
        taken += 1;
    }
    native_matches_vm(&rnd);
}

/// M9a 浮点取余清偿（M2 台账最后一项）：rt_fmod（尾数分解，孪生
/// fltspec::fmod_floor_spec 同构）== VM ops::floor_op 取余臂逐位——
/// 符号矩阵（floored 调整 +y）/ 混合整浮 / 精确整除对消零 / 次正规 /
/// 巨指数差 / inf 无入口（D042 勘误批——// 溢出同判 die）/ 复合赋值 / 循环累加。
#[test]
fn m9_fmod_enrolled() {
    // —— 符号矩阵（含异号 +y 的 floored 调整）——
    native_matches_vm("文本：7.5 % 2.0");
    native_matches_vm("文本：(0 - 7.5) % 2.0");
    native_matches_vm("文本：7.5 % (0 - 2.0)");
    native_matches_vm("文本：(0 - 7.5) % (0 - 2.0)");
    // —— 混合整浮（INT 侧 cvtsi2sd / FLT 直取）——
    native_matches_vm("文本：7 % 2.0");
    native_matches_vm("文本：7.5 % 2");
    native_matches_vm("文本：(0 - 7) % 2.0");
    native_matches_vm("文本：1.5 % 9.5"); // |x|<|y|：fmod=x
                                          // —— 精确整除：对消零（±0 不触发调整）——
    native_matches_vm("文本：2.5 % 1.25");
    native_matches_vm("文本：(0 - 2.5) % 1.25"); // −0.0 → 打印归一「0」
                                                 // —— 巨指数差 / 次正规（分解-倍增-回减循环与重规范化）——
    native_matches_vm("文本：1e300 % 3.0");
    native_matches_vm("文本：5e-324 % 1e-323"); // |x|<|y| 次正规
    native_matches_vm("文本：1e-323 % 5e-324"); // R=0 → ±0
    native_matches_vm("文本：7e-310 % 2e-310"); // 次正规重规范化
                                                // —— D042 勘误批（2026-10-31 ㊀）：inf 无入口——旧「y=inf floor 奇性／
                                                //    x=inf → NaN」矩阵随 // 溢出封哨而不可达；// 浮点溢出与 / 同判 die ——
    native_diag("文本：3.0 % (1e308 // 1e-308)", "浮点结果溢出");
    native_diag("文本：(0 - 3.0) % (1e308 // 1e-308)", "浮点结果溢出");
    native_diag("文本：(1e308 // 1e-308) % 7", "浮点结果溢出");
    native_diag("文本：(1e308 // 1e-308) % (0 - 7)", "浮点结果溢出");
    // —— 复合赋值与循环累加（FuseBin / 调用点复用）——
    native_matches_vm("名 x = 7.5\nx %= 2.0\n文本：x");
    native_matches_vm("名 s = 0.0\n循环 i 从 1 到 10 { s += i % 3.5 }\n文本：s");
    // —— 除零同文（div0 前置查先于转换）——
    native_diag("文本：1.5 % 0.0", "除以零");
    native_diag("文本：(0 - 1.5) % 0.0", "除以零");
}

/// M9b-1 多调用点布局围栏（严查 2026-10-28 由 zz_sp_probe 零断言探针转正——
/// m3_call_graph_forms 撤 zz_ 先例）：查找/切分 交序与多次调用——8A 装字节高位
/// 残留（M9b-1 主凶）的海森面全形状，原生 == VM 逐字。探针 20 形全数收编。
#[test]
fn m9b_multicall_layout_green() {
    for src in [
        "文本：查找(【a,b】, 【,】)",
        "文本：切分(【a,b】, 【,】)",
        "文本：切分(【abc】, 【x】)",
        "文本：切分(【a::b】, 【::】)",
        "文本：切分(【aXbXc】, 【X】)",
        "文本：切分(【a::b::c】, 【::】)
文本：切分(【2的10次方是1024】, 【的】)",
        "文本：切分(【a::b::c】, 【::】)
文本：1",
        "文本：1
文本：切分(【a::b::c】, 【::】)",
        "文本：切分(【a::b::c】, 【::】)
文本：切分(【q::r】, 【::】)",
        "文本：切分(【a::b::c】, 【::】)
文本：切分(【a,b】, 【,】)",
        "文本：切分(【aXbXc】, 【X】)
文本：切分(【a::b::c】, 【::】)",
        "文本：切分(【a::b::c】, 【::】)",
        "文本：切分(【a::b::c】, 【:】)",
        "文本：切分(【ab::cd】, 【::】)",
        "文本：长度(切分(【a::b::c】, 【::】))
文本：长度(切分(【q::r】, 【::】))",
        "文本：切分(【a::b::c】, 【::】)
文本：查找(【a::b::c】, 【::】)",
        "文本：查找(【a::b::c】, 【::】)
文本：切分(【a::b::c】, 【::】)",
        "文本：切分(【a::b::c】, 【::】)
文本：切分(【q::r】, 【::】)
文本：切分(【s::t】, 【::】)",
        "名 p = 切分(【a::b::c】, 【::】)
文本：长度(p)
文本：长度(p【0】)
文本：p【0】
文本：p【2】",
    ] {
        native_matches_vm(src);
    }
}

/// 严查收窄围栏（2026-10-28 P1）：BIG 值喂原 TAG_INT-only 消费点（下标/段/设种子/
/// 随机/写字节元素）——原生 == VM == 意向（tiku::big_narrow_guards 的原生层）。
/// 两条可达通道：文转数 BIG 恒形（M9b-2）＋整除/取余未归一表征。
#[test]
fn big_narrow_enrolled() {
    // 洁净检出隔离（D087）：本用例写 build/bn2.bin——语言不自动建目录，
    // 缺 build/ 时写字节失败（曾在空 build/ 检出上必红）
    std::fs::create_dir_all("build").unwrap();
    // 接受面：下标/段/种子/随机——收窄经 rt_big_to_i64；种子走 u64 直取（2^63 恰界）
    native_matches_vm(concat!(
        "名 a = 列(10, 20, 30)\n",
        "文本：a【文转数(【1】)】\n",
        "文本：a【7 // (2 ^ 70)】\n",
        "文本：段(【你好世界】, 文转数(【1】), 文转数(【2】))\n",
        "设种子(文转数(【42】))\n",
        "设种子(2 ^ 63)\n",
        "文本：随机(文转数(【1】), 文转数(【6】))\n",
    ));
    // 写字节元素值判（D059 勘误）：循环累加（树/VM Int(BigInt) 表征）＋整除零＋文转数
    native_matches_vm(concat!(
        "名 b = 列()\n",
        "名 s = 0\n",
        "循环 i 从 65 到 65 {\n",
        "  s += i\n",
        "  追加(b, s)\n",
        "}\n",
        "追加(b, 7 % 7)\n",
        "追加(b, 文转数(【65】))\n",
        "写字节(【build/bn2.bin】, b)\n",
        "名 r = 读字节(【build/bn2.bin】)\n",
        "文本：长度(r)\n",
        "文本：r【0】 + r【1】 + r【2】\n",
    ));
    // die 面：BIG 收不得 → 原值诊断（D326；不再 unwrap_or i64::MAX）、
    // 段的起止过大、写字节 0..255、设种子/随机 需要整数
    native_diag(
        "名 a = 列(10)\n文本：a【2 ^ 100】",
        "数组下标越界：1267650600228229401496703205376（长度 1）",
    );
    native_diag("文本：段(【你好世界】, 2 ^ 100, 2 ^ 100)", "段的起止过大");
    native_diag(
        "写字节(【build/bn2.bin】, 列(2 ^ 100))",
        "写字节 的字节需要 0..255 的整数",
    );
    native_diag("设种子(2 ^ 64)", "设种子 需要整数");
    native_diag("文本：随机(2 ^ 63, 2 ^ 63)", "随机 的下界需要整数");
}

/// 异号 BIG×BIG 序比较围栏（S6 前置债 A 排障转正——rt_big_cmp 异号分支极性反：
/// a 正 b 负曾返回 −1，致 fits-i64 判定/序比较全线错；tiku::big_cross_sign_guards
/// 的原生层——修复后正 vs 负全序＋fits 复合判定 native == VM == 语义）。
#[test]
fn big_cross_sign_enrolled() {
    native_matches_vm(concat!(
        "名 n = 文转数(【199】)\n",
        "名 b = -9223372036854775808\n",
        "文本：n > b\n",
        "文本：n >= b\n",
        "文本：n < b\n",
        "文本：n <= b\n",
        "文本：b < n\n",
        "文本：b <= n\n",
        "文本：b > n\n",
        "文本：b >= n\n",
    ));
    native_matches_vm(concat!(
        "文本：2 ^ 100 > -9223372036854775808\n",
        "文本：-9223372036854775808 < 2 ^ 100\n",
        "文本：2 ^ 100 >= 0 - 2 ^ 63\n",
        "文本：-2 ^ 63 < 文转数(【1】)\n",
    ));
    // fits-i64 复合判定（cgen.tsnow 自举 LoadConst 路径的运行时同形）
    native_matches_vm(concat!(
        "名 n = 文转数(【199】)\n",
        "如果 n >= -9223372036854775808 且 n <= 9223372036854775807 {\n",
        "  文本：【fits】\n",
        "} 否则 {\n",
        "  文本：【NOT-fits】\n",
        "}\n",
    ));
    // 负 BIG 起步的正向循环（LoopStep BIG 异号比界——修复的下游受益面）
    native_matches_vm(concat!(
        "名 s = 0\n",
        "循环 i 从 -2 ^ 62 到 -2 ^ 62 + 2 {\n",
        "  s += 1\n",
        "}\n",
        "文本：s\n",
    ));
}

/// X04 一字两写（NFC）原生层（2026-10-31 题面物化转正）：预组合 é 与 e+U+0301
/// 组合形是同一标识符（D031 标识符 NFC）——原生产码与 VM 同判；期望值 2 由
/// tiku::x04_nfc_guards 钉，本测钉三端之原生腿。码点转义构造，字节形态确定。
#[test]
fn x04_nfc_enrolled() {
    let pre = "\u{00E9}";
    let decomp = "e\u{0301}";
    let src = format!("名 caf{pre} = 1\ncaf{decomp} = caf{pre} + 1\n文本：caf{pre}\n");
    native_matches_vm(&src);
}

/// 严查三端同文围栏（2026-10-28 P2）：运算符/条件/重定义/调用/且或右值 诊断与 VM
/// 逐字（tiku::msg_align_guards 的原生层——曾九族静态短文案不同文）。且/或右操作
/// 数补严（D025）：「真 且 1」曾得 1，现三端同 die；短路保持（吵 不出现）。
#[test]
fn msg_align_enrolled() {
    for (src, needle) in [
        (
            "文本：真 且 1",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        (
            "文本：1 且 真",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        (
            "文本：假 或 1",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        (
            "如果 1 { }",
            "条件 的条件必须是真假值（得到 数）——你是不是想写 长度(x) > 0？",
        ),
        ("文本：-【a】", "负号只能用于数，得到 文字"),
        ("文本：非 1", "非 只能用于真假值，得到 数"),
        ("文本：1 - 【a】", "- 只能用于数（数 与 文字）"),
        ("文本：【a】 * 2", "* 只能用于数（文字 与 数）"),
        ("文本：【a】 / 2", "除法只能用于数（文字 与 数）"),
        ("文本：【a】 // 2", "整除/取余只能用于数（文字 与 数）"),
        ("文本：【a】 ^ 2", "^ 只能用于数（文字 与 数）"),
        (
            "文本：【a】 + 1",
            "+ 不能连接 文字 与 数——文字混排请用模板槽",
        ),
        ("文本：1 < 【a】", "数 与 文字 不能比大小"),
        ("名 x = 1\n名 x = 2", "x 已定义，改值请写 x = …"),
        ("名 a = 列(1)\n文本：a()", "只能调用函数，得到 数组"),
        ("名 d = {}\n文本：d()", "只能调用函数，得到 字典"),
        ("文本：2.0 ^ (2 ^ 62)", "浮点结果溢出"),
        ("文本：2.0 ^ (2 ^ 63 + 1)", "指数过大"),
    ] {
        native_diag(src, needle);
    }
    native_matches_vm(concat!(
        "函数 吵(x) {\n",
        "  文本：【吵】\n",
        "  结果 x\n",
        "}\n",
        "文本：假 且 吵(真)\n",
        "文本：真 或 吵(真)\n",
    ));
}

/// M9b 字符串家族：章 S 九题逐字（native == VM == 意向——题集单一事实源提取）
/// ＋ die 族诊断同文（与 tiku::m9b_guards 同键）。
#[test]
fn m9b_strings_green() {
    // —— 章 S 全题（extract_cases 提取；program 已是左栏中文形态）——
    let cases: Vec<_> = common::extract_cases()
        .into_iter()
        .filter(|c| c.id.starts_with('S'))
        .collect();
    assert_eq!(cases.len(), 13, "章 S 应提取 13 题（实测 {}）", cases.len());
    for c in &cases {
        native_matches_vm(&c.program); // M9b-3：浮点族 S11/S13 已转正（rt_dec_f64）
    }
    // —— 多调用点布局围栏（M9b-1：字节比较高位残留随字面量布局变的回归钉）——
    native_matches_vm(
        "文本：切分(【a::b::c】, 【::】)
文本：切分(【q::r】, 【::】)",
    );
    // —— die 族（三端同文；树/VM 侧由 tiku::m9b_guards 锁定）——
    native_diag("文本：切分(【a,b】, 【】)", "切分 的分隔符不能为空");
    native_diag("文本：替换(【abc】, 【】, 【x】)", "替换 的旧串不能为空");
    native_diag("文本：查找(1, 【a】)", "查找的第一参数需要是文字，得到 数");
    native_diag("文本：切分(【a】, 1)", "切分的第二参数需要是文字，得到 数");
    native_diag(
        "文本：替换(【a】, 【b】)",
        "替换 需要 3 个参数：替换(串, 旧, 新)",
    );
    native_diag("文本：去空白(1)", "去空白 的参数需要是文字，得到 数");
    native_diag("文本：大写(【a】, 【b】)", "大写 需要 1 个参数");
    native_diag(
        "文本：结尾是(【a】)",
        "结尾是 需要 2 个参数：结尾是(串, 后缀)",
    );
}

/// M9b-2 文转数：整数族三端逐字（BIG 恒形——打印/比较观测等价）＋语法 die 族
/// 同文＋浮点缓付显式 die（M9b-3 正确舍入算法转正；VM 侧真值由题集 S11/S13 钉死）。
#[test]
fn m9b2_tonum_green() {
    // —— 整数族（tree/VM 逐字；含符号/下划线/前导零/越 Small 界）——
    native_matches_vm(
        "文本：文转数(【42】)
文本：文转数(【-7】)
文本：文转数(【+7】)
文本：文转数(【007】)",
    );
    native_matches_vm(
        "文本：文转数(【1_000】)
文本：文转数(【0】)",
    );
    native_matches_vm("文本：文转数(【9223372036854775808】)");
    native_matches_vm("文本：文转数(【-123456789012345678901234567890】)");
    // —— 浮点：M9b-3 转正（rt_dec_f64 正确舍入——三端逐字）——
    native_matches_vm("文本：文转数(【1.5】)");
    native_matches_vm("文本：文转数(【1e2】)");
    // —— 语法 die 族（三端同文；树/VM 侧由 tiku::m9b_guards 锁定）——
    native_diag("文本：文转数(【】)", "文转数 需要合法的数");
    native_diag("文本：文转数(【abc】)", "文转数 需要合法的数");
    native_diag("文本：文转数(【+】)", "文转数 需要合法的数");
    native_diag("文本：文转数(【5.】)", "文转数 需要合法的数");
    native_diag("文本：文转数(【.5】)", "文转数 需要合法的数");
    native_diag("文本：文转数(【1e】)", "文转数 需要合法的数");
    native_diag("文本：文转数(【1 2】)", "文转数 需要合法的数");
    native_diag("文本：文转数(【１２】)", "文转数 需要合法的数"); // 全角：词法器职责层
    native_diag("文本：文转数(【1.5x】)", "文转数 需要合法的数");
    native_diag("文本：文转数(1)", "文转数 的参数需要是文字");
    native_diag("文本：文转数(【1】, 【2】)", "文转数 需要 1 个参数");
}

/// 2026-10-27 审计围栏（原生侧）：与 tiku::audit2_guards 同族五案——
/// 顶层 结果 die（曾静默 exit 0）｜孤儿 跳出 编译转 Throw（曾 unwrap panic）｜
/// 浮点循环界无副作用泄漏 die｜内置遮蔽 mine（曾得 1）｜seed 越界 die（曾回退）。
#[test]
fn m8_audit_fences() {
    // P1：顶层 结果——stdout 前序保留 + exit 127 + stderr 同键（曾静默 exit 0）
    {
        let n = compile_src("文本：1\n结果 5\n文本：2");
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 127, "顶层结果应走 rt_die");
        assert_eq!(out1, b"1\n", "stdout 前序输出应保留");
        assert!(
            String::from_utf8_lossy(&out2).contains("结果 不在函数内"),
            "stderr 实得 {:?}",
            String::from_utf8_lossy(&out2)
        );
    }
    // P2：孤儿 跳出（编译转 Throw）——exit 127 同形
    native_diag("跳出", "跳出 不在循环内");
    // P3：浮点循环界——**stdout 必须为空**（副作用不泄漏），die 同文
    native_diag("循环 i 从 1.5 到 2 {\n  文本：i\n}", "循环的起止必须是整数");
    // P4：内置遮蔽（定义先于使用）——原生 == VM（曾得 1）
    native_matches_vm("函数 长度(a) {\n  结果 【mine】\n}\n文本：长度(【x】)");
    // P5：seed 越界 BIG——die 同文（与 VM 对齐）
    native_diag("设种子(2 ^ 70)\n文本：随机(1, 6)", "设种子 需要整数");
}

/// 2026-10-27 审计二波围栏（原生侧）：T1 迭代器跨帧冲突（VM 帧私有化后 == 树）｜
/// T3 文字比大小 rt_strcmp 码点序（M2 台账「原生缓付」清偿）——与树/VM 对拍。
#[test]
fn m8_audit2_fences() {
    // T1：外层「循环于」body 调用含「循环于」的函数（两帧迭代器寄存器同号 8）——
    // 曾 VM 静默少跑（外层迭代器被内层覆写）——修复后 == 树 == 原生 三轮完整
    native_matches_vm(concat!(
        "函数 内() {\n",
        "  文本：【垫】\n",
        "  循环 y 于 [7, 8, 9] {\n",
        "    文本：y\n",
        "  }\n",
        "}\n",
        "循环 x 于 [1, 2, 3] {\n",
        "  内()\n",
        "  文本：x\n",
        "}\n",
    ));
    // T3：文字比大小（码点序：甲 U+7532 > 乙 U+4E59）
    native_matches_vm("文本：【乙】 > 【甲】\n文本：【甲】 < 【乙】\n文本：【甲】 > 【甲】\n文本：【乙】 < 【乙】");
    native_matches_vm("文本：【ab】 < 【b】\n文本：【b】 > 【ab】\n文本：【ab】 < 【ab】");
}

/// 阶段 5 前置围栏：编译确定性——同一程序两次编译逐字节一致。
/// 自举验收（「昙雪」写「昙雪」，ELF 与 Rust 版逐字节一致）的地基：编译器不得有
/// 任何非确定源（HashMap 遍历序等）。这里把「程序 × 常量池 × 标签解析 ×
/// rodata 布局」全链路锁死。
#[test]
fn compile_deterministic() {
    let src = concat!(
        "函数 阶乘(n) {\n",
        "  如果 n <= 1 { 结果 1 }\n",
        "  结果 n * 阶乘(n - 1)\n",
        "}\n",
        "文本：阶乘(5)\n",
        "名 表 = {【甲】: 1, 【乙】: 2}\n",
        "循环 k 于 表 {\n",
        "  文本：【{k}={表[k]}】\n",
        "}\n",
        "文本：3.14\n",
        "文本：【x{1+2}y】\n",
    );
    let a = compile_src(src);
    let b = compile_src(src);
    assert_eq!(a.img, b.img, "两次编译必须逐字节一致");
    assert_eq!(a.code_len, b.code_len);
}
/// M9b-3 攻坚式②（机器裁决二分）：**跨调用持余数**——big 取余结果存变量，
/// 跨函数调用与字符串分配后复读，余数必须稳定（bump 对象永生）。
/// 绿 ⇒ divmod 稳定实锤（bug 在已失首稿的槽位管理）；红 ⇒ mag_divmod 余数
/// 指死栈帧实锤（攻坚三轮假设②转正）。三形状覆盖：函数调用／串分配／嵌套算术。
#[test]
fn m9b3_divmod_remainder_across_calls() {
    // 形状 1：余数跨函数调用后复读（rt_dec_f64「跨两调用持 low」的 TanSnow 级模拟）
    native_matches_vm(
        "名 a = 2 ^ 100\n名 b = 2 ^ 70 + 1\n名 r = a % b\n函数 f(x) { 结果 x * 2 }\n名 s = f(3)\n文本：r\n文本：s\n文本：r == a - b",
    );
    // 形状 2：余数跨大串分配（bump 推进）后复读
    native_matches_vm(
        "名 r = (2 ^ 100) % 97\n名 pad = 【】\n循环 i 从 1 到 64 { pad += 【ABCDEFGH】 }\n文本：r\n文本：长度(pad)",
    );
    // 形状 3：余数链（连续取余，各自跨后续计算复读）
    native_matches_vm(
        "名 n = 2 ^ 90 + 12345\n名 r1 = n % 1000\n名 r2 = n % 997\n名 r3 = n % 99\n文本：r1\n文本：r2\n文本：r3\n文本：r1 + r2 + r3",
    );
}
/// M9b-3：文转数浮点族三端落地（rt_dec_f64 正确舍入——孪生 fltspec::dec_f64_spec
/// 逐行同构；guard/round/sticky＋次正规路径）。题面 S11/S13 由 m9b_strings_green
/// 翻转收编；本测试钉边界族＋die 族。
#[test]
fn m9b3_tonum_flt_green() {
    // —— 常观与正确舍入（0.1 不可表示、长小数截断）——
    native_matches_vm("文本：文转数(【0.1】)\n文本：文转数(【0.30000000000000004】)");
    native_matches_vm("文本：文转数(【3.14159265358979323846264338327950288】)");
    native_matches_vm("文本：文转数(【-0.5】)\n文本：文转数(【+2.5e3】)");
    // —— 正规/次正规边界 ——
    native_matches_vm("文本：文转数(【2.2250738585072014e-308】)"); // 最小正规
    native_matches_vm("文本：文转数(【2.225073858507201e-308】)"); // 最小正规 −1 ulp 邻
    native_matches_vm("文本：文转数(【4.9e-324】)"); // 次正规最深邻
    native_matches_vm("文本：文转数(【2.4e-324】)"); // 舍至 0 邻
    native_matches_vm("文本：文转数(【1e308】)");
    // —— 快出与下溢（得 0 不是错）——
    native_matches_vm("文本：文转数(【1e-400】)\n文本：文转数(【-1e-400】)");
    // —— 溢出 die（D042：无 Infinity；VM「浮点超出范围」子串逐字）——
    native_diag("文本：文转数(【1e309】)", "浮点超出范围");
    native_diag("文本：文转数(【1.5e3008】)", "浮点超出范围");
    native_diag("文本：文转数(【-9e999】)", "浮点超出范围");
    // —— D385：位数恰 1024 的舍入溢出（e≥0 支路曾只看位数 >1024——DBL_MAX 之上、
    // 2^1024 之下的值落进 rt_big_to_f64 域外）。N ≥ 2^1024−2^970（舍入中点）即溢出；
    // 中点之下最近的三个十进制邻值仍是 DBL_MAX（位数 1024 不误伤）——
    native_diag("文本：文转数(【1.7976931348623159e308】)", "浮点超出范围");
    native_diag("文本：文转数(【-1.7976931348623159e308】)", "浮点超出范围");
    native_matches_vm(
        "文本：文转数(【1.7976931348623157e308】)\n文本：文转数(【1.7976931348623158e308】)\n文本：文转数(【-1.7976931348623158e308】)",
    );
    {
        // 舍入中点的精确十进制（309 位整数）：恰为中点 → 溢出；少 1 → DBL_MAX
        use num_bigint::BigInt;
        let one = BigInt::from(1u8);
        let mid = (one.clone() << 1024u32) - (one.clone() << 970u32);
        native_diag(&format!("文本：文转数(【{mid}e0】)\n"), "浮点超出范围");
        let below = &mid - &one;
        native_matches_vm(&format!("文本：文转数(【{below}e0】)\n文本：文转数(【-{below}e0】)\n"));
    }
}

/// S5-1 前置债三件（章 T）：位运算族＋字节 IO＋字符 三端逐字——阶段 5 A 形态
/// 产码刚需（位打包/重定位/产 ELF）。die 族三端同文（树/VM 侧由 tiku::s5_1_guards
/// 锁定）；多调用点布局围栏承 M9b-1 教训。
#[test]
fn s5_1_prereq_green() {
    // —— 章 T 全题（extract_cases 提取；program 已是左栏中文形态）——
    let cases: Vec<_> = common::extract_cases()
        .into_iter()
        .filter(|c| c.id.starts_with('T'))
        .collect();
    assert_eq!(cases.len(), 10, "章 T 应提取 10 题（实测 {}）——D258 补 T10", cases.len());
    for c in &cases {
        native_matches_vm(&common::sandbox_io(
            &c.program,
            "native",
            &["梦.bin", "梦2.bin", "梦3.bin", "梦4.bin"],
        ));
    }
    // —— 多调用点布局围栏（M9b-1：高位残留随字面量布局漂移的回归钉同款）——
    native_matches_vm("文本：位与(12, 10)\n文本：位与(12, 10)");
    native_matches_vm("文本：左移(3, 4)\n文本：左移(3, 4)\n文本：右移(48, 4)");
    native_matches_vm("文本：字符(65)\n文本：字符(20013)");
    // —— BIG 收窄组合（覆盖缺口反问补）：原生 文转数＝BIG 恒形，位运算/字符 经
    // rt_big_to_i64 收窄——编译器「文转数→位运算」的真实组合面；limb1 合成＋
    // 负值收窄双臂全命中 ——
    native_matches_vm(
        "文本：位与(文转数(【12】), 10)\n文本：左移(文转数(【3】), 4)\n文本：字符(文转数(【65】))",
    );
    native_matches_vm(
        "文本：位或(文转数(【4294967296】), 1)\n文本：右移(文转数(【-4294967296】), 8)",
    );
    // —— 边界与负数域（MIN 恰达界不误伤；全一带号右移；掩码组合）——
    native_matches_vm(
        "文本：左移(-4611686018427387904, 1)\n文本：右移(-1, 63)\n文本：位与(位反(0), 255)",
    );
    // —— die 族（三端同文；「得到 数」族为 rt_die_typ 拼装）——
    native_diag("文本：位与(1)", "位与 需要 2 个参数：位与(数, 数)");
    native_diag("文本：位与(1.5, 1)", "位与 的参数需要整数");
    native_diag("文本：位与(2 ^ 100, 1)", "位与 的参数需要 64 位内的整数");
    native_diag("文本：位反(1, 2)", "位反 需要 1 个参数");
    native_diag("文本：左移(1, 64)", "左移 的位数需要 0..63 的整数");
    native_diag("文本：左移(1, -1)", "左移 的位数需要 0..63 的整数");
    native_diag("文本：左移(1, 63)", "左移 超出 64 位范围");
    native_diag("文本：左移(2 ^ 62, 1)", "左移 超出 64 位范围");
    native_diag("文本：右移(1, -1)", "右移 的位数需要 0..63 的整数");
    native_diag("文本：字符(1.5)", "字符 的参数需要整数");
    native_diag("文本：字符(55296)", "字符 的码点超出 Unicode 范围");
    native_diag("文本：字符(1114112)", "字符 的码点超出 Unicode 范围");
    native_diag("写字节(1, 列())", "写字节 的文件名需要是文字，得到 数");
    native_diag("写字节(【梦.bin】, 1)", "写字节 的内容需要是数组，得到 数");
    native_diag(
        "写字节(【梦.bin】, 列(1, 256))",
        "写字节 的字节需要 0..255 的整数",
    );
    native_diag(
        "写字节(【梦.bin】, 列(-1))",
        "写字节 的字节需要 0..255 的整数",
    );
    native_diag("读字节(1)", "读字节 的文件名需要是文字，得到 数");
}

/// rt_call ABI 自持围栏（S6 前置债 A 续案，2026-10-31）：尾部 dst 写曾直取 r13——
/// 被调方改写 r13 即写穿任意堆址（16 字节 Val{NULL,0} 践踏，自举 cgen 产码字节
/// 1420 定影；用户码 BIG 路径 staging 与 rt_numscan 立即数皆可触发，p2c 全量段
/// 错误同源）。修后 ABI＝被调方仅须保全 rbp/rsp——本围栏钉三形：函数内 BIG 加法
/// （r12/r13 staging）、函数内 文转数（rt_numscan r13=10）、跨两层 rt_call 的
/// BIG 链。tiku::rtcall_abi_anchors 钉树/VM 期望值，本测钉原生==VM。
#[test]
fn rtcall_abi_selfcontained() {
    native_matches_vm("函数 f() {\n  名 b = 2 ^ 100\n  结果 b + 1\n}\n文本：f()");
    native_matches_vm("函数 g() {\n  名 n = 文转数(【199】)\n  结果 n\n}\n文本：g()");
    native_matches_vm(
        "函数 h() {\n  结果 2 ^ 100\n}\n函数 k() {\n  名 x = h()\n  结果 x * 2\n}\n文本：k()",
    );
}

/// S5-7b 排障探针（已修留档）：argv 串「写穿」复现——**定影后真因＝open 以 C 串
/// 读名而 StrObj 字节无 NUL**（len%16==0 时垫零缺失→内核扫描越名界→文件名＝名＋
/// 自家内容缓冲首字节；模拟器 vfs 键名 23B＝「elf2_comp.elf.p1」+ELF 头 7B 实证）。
/// 修＝四 open 点 NUL 终结草稿（str_new(len+1)＋memcpy）。本探针用修复前的
/// cgen_probe5.elf 复现旧行为（诊断方法论留档：模拟器 vfs 键名收割＋awatch 地址
/// 监视＋燃料分幅）——11 分钟长跑故 ignore。
#[test]
#[ignore = "写穿复现探针（bug 已修 2026-11-01——留档诊断方法论；11 分钟长跑；时代工件 build/pdB 不入库，缺席即跳过＝非语义围栏）"]
fn probe_argv_stomp() {
    // 时代工件（S5-7b 排障现场）从未入库——缺席即跳过（方法论留档，非语义围栏）
    if !std::path::Path::new("build/pdB/cgen_probe5.elf").exists() {
        eprintln!("跳过：build/pdB 时代工件缺席（S5-7b 排障方法论留档，输入不入库）");
        return;
    }
    let img = std::fs::read("build/pdB/cgen_probe5.elf").expect("cgen_probe5.elf");
    let dump = std::fs::read("build/pdB/dump_comp.txt").expect("dump_comp.txt");
    let mut e = Emu::new(&img).unwrap();
    e.argv = vec![
        "cgen.elf".into(),
        "--映像".into(),
        "dump_comp.txt".into(),
        "elf2_comp.elf".into(),
    ];
    e.setup_initial_stack();
    e.vfs.insert("dump_comp.txt".into(), dump);
    e.fuel = 80_000_000_000; // comp 幕全量（3e10 不够——实测）
                             // 写穿目标场：argv[2]/argv[3] StrObj 的 len 字段（@0x925230/0x925250——首探针
                             // 实证 args 串布局）——任何写入学程内命中即记 rip
    e.awatch = Some((0x925230, 0x925260));
    let r = e.run();
    println!("STDERR: {}", String::from_utf8_lossy(&e.out2));
    println!("run result: {:?}", r.map(|_| ()));
    println!("exit: {}", e.exit);
    println!(
        "TLOG {} 条（awatch 命中 0x925230..60——len 场写入现场）:",
        e.tlog.len()
    );
    for (rip, addr, v) in e.tlog.iter().take(40) {
        println!("  rip={:#x} addr={:#x} val={:#x}", rip, addr, v);
    }
    let mut keys: Vec<_> = e.vfs.keys().cloned().collect();
    keys.sort();
    for k in &keys {
        println!("VFS KEY len={} bytes={:02x?}", k.len(), k.as_bytes());
    }
    // 术后扫描：argv 三串（--映像/dump_comp.txt/out.elf）的 StrObj len 字段——
    // 写穿探针（len 被改写即 M4-19 族现行）。len 字段＝字节长（bu_ar 逐字节扫描
    // 至 NUL）——「--映像」＝8 字节（2＋3＋3）非 3 字符。扫描限低堆 64KB
    // （args 串所在；0x10bff* 的栈区 C 串为假阳性排除）
    let want: [(&[u8], u64); 2] = [(b"dump_comp.txt", 13), (b"out.elf", 7)];
    let heap_lo = 0x919fa8usize - BASE as usize; // HeapStart（trace 实证）
    for (pat, elen) in want {
        let mut found = 0;
        let mut scan = heap_lo;
        while scan + pat.len() + 24 < e.mem.len() {
            if e.mem[scan..scan + pat.len()] == *pat {
                let hdr = scan - 16;
                let rc = u64::from_le_bytes(e.mem[hdr..hdr + 8].try_into().unwrap());
                let l = u64::from_le_bytes(e.mem[hdr + 8..hdr + 16].try_into().unwrap());
                println!(
                    "ARGS-STR {:?} @ {:#x} rc={} len={} (期望 {}) {}",
                    String::from_utf8_lossy(pat),
                    BASE + hdr as u64,
                    rc,
                    l,
                    elen,
                    if l == elen { "OK" } else { "★写穿现行" }
                );
                found += 1;
                if found >= 2 {
                    break;
                }
            }
            scan += 1;
        }
        if found == 0 {
            println!("ARGS-STR {:?} 未找到", String::from_utf8_lossy(pat));
        }
    }
    println!("TLOG {} 条（awatch 命中——写穿现场）:", e.tlog.len());
    for (rip, addr, v) in e.tlog.iter().take(40) {
        println!("  rip={:#x} addr={:#x} val={:#x}", rip, addr, v);
    }
}

/// 0.x 台账清偿（2026-11-01）原生层：随机 span 溢出显式 die（曾 div 0 SIGFPE）
/// ＋前向引用同名内置遮蔽（p4 用户函数胜内置／p3 未定义 die）——tiku 树/VM 层
/// 同款围栏的真机升级前置
#[test]
fn ledger_repay_native() {
    native_diag("文本：随机(-1, 9223372036854775807)", "随机的范围过大");
    native_diag(
        "文本：随机(-9223372036854775808, 9223372036854775807)",
        "随机的范围过大",
    );
    native_diag("文本：随机(0, 9223372036854775807)", "随机的范围过大");
    native_matches_vm(
        "设种子(42)
文本：随机(0, 9223372036854775806) >= 0",
    );
    native_matches_vm(
        "函数 f(a) { 结果 长度(a) }
函数 长度(x) { 结果 999 }
文本：f([1,2,3])",
    );
    native_diag(
        "文本：长度([1,2])
函数 长度(x) { 结果 0 }",
        "未定义的变量：长度",
    );
}

/// 0.x 台账：try 非局部出口必须清 try 栈（原生与 VM 共用字节码，故同案裁决）。
/// 旧实现：跳出 绕过 TryPop，后续 1/0 命中残留 handler，被 `结果 42` 吞掉。
#[test]
fn try_stack_cleanup_native() {
    let src = "函数 f() {\n  循环 i 从 1 到 1 {\n    尝试 {\n      跳出\n    } 接住 (e) {\n      结果 42\n    }\n  }\n  文本：1 / 0\n  结果 0\n}\n文本：f()";
    let (o, e, c) = run_emu(&compile_src(src).img);
    assert_eq!(c, 127, "应走 rt_die");
    assert!(
        o.is_empty(),
        "不应有 stdout：{:?}",
        String::from_utf8_lossy(&o)
    );
    assert!(
        String::from_utf8_lossy(&e).contains("除以零"),
        "stderr 应含除以零：{:?}",
        String::from_utf8_lossy(&e)
    );
}

/// 审计回归（0.x 台账）：浮点左操作数 + BIG 右操作数。
/// 旧实现 rt_big_to_f64 覆盖 xmm0，1.5+10^30 被算成 2×10^30、1.5<10^30 为假。
#[test]
fn native_float_big_rhs() {
    let src = "文本：1.5 + 10 ^ 30
文本：1.5 - 10 ^ 30
文本：1.5 * 10 ^ 30
文本：1.5 / 10 ^ 30
文本：1.5 < 10 ^ 30
文本：1.5 > 10 ^ 30
文本：1.5 <= 10 ^ 30
文本：1.5 >= 10 ^ 30";
    let want = "1000000000000000000000000000000
-1000000000000000000000000000000
1500000000000000200000000000000
0.0000000000000000000000000000015
true
false
true
false";
    assert_eq!(String::from_utf8(vm_output(src)).unwrap(), want, "VM 基线");
    native_matches_vm(src);
}

/// 审计回归（0.x 台账 → D112 翻案）：幂估计 fence 曾为 64−bitlen 倒数。
/// 0.x 时代修它会放行 2^65000+，而原生大数乘/转十进制在该位宽另出错数，
/// 按 D042「算不出显式停」暂留假拒止损。D100/D106 修平大数乘与十进制转换
/// 后前提失效；D112 改正数（bitlen），假拒/假受双向分歧俱灭——
/// 放行侧全数字与 VM 逐字节对拍（本测），越栏侧同栏 die（d112_pow_est_guard）。
#[test]
fn native_pow_large_matches_vm_now() {
    // 19567 位全数字对拍（0.x 时代此处错数——旧伤复查实证已平）
    native_matches_vm(
        "名 x = 2 ^ 65000
文本：长度(转字(x))
文本：转字(x)",
    );
    // 第二位宽（3 底 2.4 万位）同拍——防位宽特化回归
    native_matches_vm(
        "名 x = 3 ^ 50000
文本：长度(转字(x))
文本：转字(x)",
    );
}

/// 审计回归（0.x 台账）：写字节遇 BIG 元素不得改写用户数组。
/// 旧实现把收窄后的 i64 写回 payload 却保留 TAG_BIG，随后打印按 BigObj* 解引用。
#[test]
fn native_write_bytes_big_element_no_mutation() {
    let src = "名 a = [2 ^ 100 % 251]
文本：a
写字节（【zb2.bin】, a)
文本：a
文本：读字节（【zb2.bin】)";
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.run().unwrap();
    assert_eq!(e.exit, 0);
    assert_eq!(String::from_utf8_lossy(&e.out1), "[1]\n[1]\n[1]\n");
}

/// 审计回归（0.x 台账）：缺省参数表达式内部含比较/短跳时，
/// 发射器曾把第一个 Jump 当块尾，导致「未知标签」编译 panic。
#[test]
fn native_default_expr_jumps() {
    let src = "函数 f(x = 1 < 2) { 结果 x }
函数 g(x = 1 == 1 且 2 > 1) { 结果 x }
文本：f()
文本：f(假)
文本：g()
文本：g(假)";
    assert_eq!(
        String::from_utf8(vm_output(src)).unwrap(),
        "true\nfalse\ntrue\nfalse"
    );
    native_matches_vm(src);
}

/// D065 行界律：原生 拆行 与 VM 逐字（尾终止符不产空行、空串零行）
#[test]
fn d065_lines_boundary_native() {
    native_matches_vm("文本：长度(拆行(【a\\n】))");
    native_matches_vm("文本：拆行(【a\\n】)");
    native_matches_vm("文本：拆行(【a\\n\\n】)");
    native_matches_vm("文本：拆行(【\\n】)");
    native_matches_vm("文本：长度(拆行(【】))");
    native_matches_vm("文本：拆行(【a\\nb】)");
}

/// D065 壳律：原生 引 与 VM 逐字（转义 " \ 换行 制表 回车；其余照原样）
#[test]
fn d065_quote_escapes_native() {
    native_matches_vm("文本：引(【a\"b\\\\c】)");
    native_matches_vm("文本：引(【换\\n行】)");
    native_matches_vm("文本：引(【制\\t表】)");
    native_matches_vm("文本：引(【】)");
    native_matches_vm("文本：引(【中文和😀都照原样】)");
    native_matches_vm("文本：长度(引(【a\"b\\\\c】))");
}

/// D065 流终律：`标准输入()` 是"没有名字的读文件"——CRLF 归一、行语义归 拆行、空输入零行
#[test]
fn d065_stdin_native() {
    let n = compile_src("名 t = 标准输入()\n文本：长度(拆行(t))\n文本：t");
    let mut e = Emu::new(&n.img).unwrap();
    e.stdin_buf = "a\r\nb\n".to_string().into_bytes();
    e.run().unwrap();
    let want: Vec<u8> = "2\na\nb\n\n".to_string().into_bytes();
    assert_eq!(e.out1, want, "标准输入：回车换行归一＋拆行两行");

    let n2 = compile_src("文本：长度(拆行(标准输入()))");
    let mut e2 = Emu::new(&n2.img).unwrap();
    e2.run().unwrap();
    assert_eq!(e2.out1, b"0\n", "空输入 → 零行");

    let n3 = compile_src("文本：标准输入(1)");
    let mut e3 = Emu::new(&n3.img).unwrap();
    e3.run().unwrap();
    assert_eq!(e3.exit, 127);
    assert!(
        String::from_utf8_lossy(&e3.out2).contains("标准输入 不需要参数"),
        "参数守卫"
    );
}

/// D066 接合律：原生 连接 与 VM 逐字（空数组／单元素／多元素／空分隔符／往返）
#[test]
fn d066_join_native() {
    // 空数组 → 空串：改以长度断言（比对器以「行拼接无终行换行」建模，单空行不可表）
    native_matches_vm("文本：长度(连接(列(), 【,】))");
    native_matches_vm("文本：连接(列(【a】), 【,】)");
    native_matches_vm("文本：连接(列(【a】, 【b】, 【c】), 【,】)");
    native_matches_vm("文本：连接(列(【a】, 【b】), 【】)");
    native_matches_vm("文本：连接(列(【】, 【】), 【-】)");
    native_matches_vm(r"文本：连接(拆行(【x\ny\nz】), 【|】)");
    native_matches_vm("文本：长度(连接(列(【ab】, 【cde】), 【,】))");
}

/// D069：大数转十进制缓冲曾按 4×(2n+8) 分配——肢体占 n 槽、分组需 ≈1.07n 槽，
/// n>114 肢（≈1,100 位）起分组区下沉踩坏正在做被除数的肢体，输出变长且中段补零
/// （静默错值）。围栏取 1,300 位与 2,000 位两档，与 VM 逐字节。
#[test]
fn d069_big_decimal_buffer() {
    native_matches_vm("文本：9 ^ 1300");
    native_matches_vm("文本：9 ^ 2000");
    native_matches_vm("文本：长度(转字(9 ^ 2000))");
}

/// D069：零参内置的实参守卫在原生面同样生效（显式停，exit 127）
#[test]
fn d069_zero_arg_arity_native() {
    for (src, needle) in [
        ("文本：参数表(1)", "参数表 不需要参数"),
        ("文本：时钟(1)", "时钟 不需要参数"),
        ("文本：读行(1)", "读行 不需要参数"), // D089：原生曾静默忽略实参
    ] {
        let n = compile_src(src);
        let mut e = Emu::new(&n.img).unwrap();
        e.run().unwrap();
        assert_eq!(e.exit, 127, "{}：应显式停", src);
        let err = String::from_utf8_lossy(&e.out2);
        assert!(err.contains(needle), "{}：stderr 实得 {}", src, err);
    }
}

/// D070 块内函数名预扫：原生与 VM 逐字（互递归／前向单边／混排）
#[test]
fn d070_block_fn_hoist_native() {
    native_matches_vm(
        "如果 真 {\n  函数 a(n) { 结果 b(n) }\n  函数 b(n) { 结果 n + 1 }\n  文本：a(41)\n}",
    );
    native_matches_vm("如果 真 {\n  名 a = 7\n  函数 f(x) { 结果 x + a }\n  文本：f(1)\n}");
}

/// D092（D070 补完）：函数体即块——体内 函数定 预扫；原生与 VM 逐字
/// （曾三端两派：编译函数体无预扫，兄弟后向引用 LoadGlobal die 而树端 fn_names 可见）
#[test]
fn d092_fn_body_hoist_native() {
    native_matches_vm("函数 f() {\n  函数 g() {\n    文本：【g调h】\n    h()\n  }\n  函数 h() {\n    文本：【h内】\n  }\n  g()\n}\nf()\n");
    native_matches_vm("函数 外(n) {\n  函数 a(x) { 结果 b(x) }\n  函数 b(x) { 结果 x + 1 }\n  结果 a(n)\n}\n文本：外(41)\n");
}

/// D072 S5-2b：原生与 VM 在 Unicode 标识符上逐字（NFC 归一后同名同槽）
#[test]
fn d072_unicode_identifiers_native() {
    native_matches_vm("名 caf\u{00E9} = 1\n文本：caf\u{00E9} + 1");
    native_matches_vm("名 caf\u{0065}\u{0301} = 1\n文本：caf\u{0065}\u{0301} + 1");
    native_matches_vm("名 а = 7\n文本：а");
    native_matches_vm("名 \u{AC01} = 5\n文本：\u{AC01}");
}
/// D073：原生尝试栈护栏（rt_try_push 1024）与 VM/树同判——重抛形态 exit 127
#[test]
fn d073_try_depth_native() {
    let n = compile_src(
        "函数 f(n) {\n  尝试 {\n    f(n + 1)\n  } 接住(e) {\n    错：e\n  }\n}\nf(0)\n",
    );
    let mut e = Emu::new(&n.img).unwrap();
    e.run().unwrap();
    assert_eq!(e.exit, 127, "护栏应显式停");
    let err = String::from_utf8_lossy(&e.out2);
    assert!(
        err.contains("尝试嵌套过深（护栏 1024）（第 5 行）"),
        "实得 {}",
        err
    );
}

/// D073：病态长组合符词——阻断扫描曾无早退（VM O(n²)≈28s/6KB），修后同形
#[test]
fn d073_marks_parity_native() {
    native_matches_vm("名 a\u{0301}\u{0301}\u{0301}\u{0301}\u{0301} = 1\n文本：a\u{0301}\u{0301}\u{0301}\u{0301}\u{0301}");
}

/// D075（？008 裁定 B）：内置一等值——原生 TAG_BUILTIN 既有能力，
/// 树端追平后三端同权（存变量/作实参/类型/打印/判等）。
#[test]
fn d075_builtin_first_class_native() {
    native_matches_vm(
        "名 f = 长度\n文本：f(【abc】)\n文本：类型(f)\n文本：f == 长度\n文本：f == 追加",
    );
    native_matches_vm("函数 应用(f, x) { 结果 f(x) }\n文本：应用(长度, 【梦码】)");
}

/// D075：块内提升的函数名遮蔽同名内置——原生同判（声明前调用读作 空）
#[test]
fn d075_block_fn_shadow_builtin_native() {
    native_diag(
        "如果 真 {\n  文本：长度()\n  函数 长度() { 结果 1 }\n}",
        "只能调用函数，得到 空",
    );
}

/// D077 迭代六律：入口快照＋三域封闭——原生与 VM 逐字节同判
#[test]
fn d077_iteration_native() {
    native_matches_vm("名 a = [1, 2, 3]\n循环 x 于 a {\n  文本：x\n  追加(a, x)\n}\n文本：长度(a)");
    native_matches_vm("名 a = [1, 2, 3]\n循环 x 于 a {\n  a[0] = 99\n  文本：x\n}\n文本：a");
    native_matches_vm(
        "名 d = {【a】: 1}\n循环 k 于 d {\n  d[【a】] = 9\n  文本：d[k]\n  d[【b】] = 2\n}\n文本：长度(d)",
    );
    native_matches_vm(
        "名 内 = [1]\n名 外 = [内]\n循环 x 于 外 {\n  内[0] = 9\n  文本：x[0]\n}\n文本：内",
    );
    native_matches_vm(
        "名 n = 0\n函数 f() {\n  n += 1\n  结果 [1, 2]\n}\n循环 x 于 f() { 文本：x }\n文本：n",
    );
    native_matches_vm("名 a = [1, 2]\n循环 a 于 a { 文本：a }\n文本：a");
    native_matches_vm("名 a = [[1], [2]]\n循环 x 于 a {\n  x = [9]\n  文本：x\n}\n文本：a");
    native_matches_vm(
        "循环 x 于 [] { 文本：x }\n循环 c 于 【】 { 文本：c }\n循环 k 于 {} { 文本：k }\n文本：【done】",
    );
    native_matches_vm("名 s = 【a😀b】\n循环 c 于 s { 文本：c }\n文本：长度(s)");
    native_matches_vm("名 d = {【下一个】: 函数() { 结果 9 }}\n循环 k 于 d { 文本：k }");
    native_matches_vm(
        "循环 x 于 [1, 2, 3, 4] {\n  如果 x == 2 { 继续 }\n  如果 x == 4 { 跳出 }\n  文本：x\n}\n文本：【done】",
    );
}

/// D077 三域封闭：原生诊断 == VM（剥「原生运行时：」前缀，含行号）
#[test]
fn d077_iteration_diag_native() {
    native_diag_line("循环 x 于 1 {\n  文本：x\n}");
    native_diag_line("循环 x 于 真 {\n  文本：x\n}");
    native_diag_line("循环 x 于 空 {\n  文本：x\n}");
    native_diag_line("函数 f() { 结果 1 }\n循环 x 于 f {\n  文本：x\n}");
}

/// D080：运行面单一规范形——英文/混合形态的值与诊断在原生同判
#[test]
fn d080_runtime_surface_native() {
    native_matches_vm(
        "text: true\ntext: false\ntext: null\ntext: typeof(1)\ntext: typeof(`a`)\ntext: typeof([])\ntext: typeof({})\ntext: typeof(fn() { result 1 })",
    );
    native_diag_line("text: 1 / 0");
    // 混合形态（中文关键字＋英文关键字）且不产生 stdout——诊断仍中文
    native_diag_line("如果 假 {\n  text: 1\n}\nname x = 1\ntext: x / 0");
}

/// D102：打印超 64 层截断为〈…〉——树/VM/原生三端逐字（曾原生受控 die）
#[test]
fn d102_deep_print_three_backends() {
    let src = "名 a = 1\n循环 i 从 1 到 100 { a = [a] }\n文本：a";
    let want = tree_output(src);
    assert!(String::from_utf8_lossy(&want).contains("〈…〉"), "树应截断");
    assert_eq!(vm_output(src), want, "VM");
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(
        out2.is_empty(),
        "原生诊断：{:?}",
        String::from_utf8_lossy(&out2)
    );
    let mut want_nl = want.clone();
    want_nl.push(b'\n');
    assert_eq!(out1, want_nl, "原生");
}

/// D102：环结构打印截断（两端同形，不 die）
#[test]
fn d102_cyclic_print_three_backends() {
    let src = "名 a = []\n追加(a, a)\n文本：a";
    let want = tree_output(src);
    assert!(String::from_utf8_lossy(&want).contains("〈…〉"));
    assert_eq!(vm_output(src), want, "VM");
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(out2.is_empty());
    let mut want_nl = want.clone();
    want_nl.push(b'\n');
    assert_eq!(out1, want_nl, "原生");
}

/// D102：环结构判等三端 true（已访对链；D098 台账取舍清偿）
#[test]
fn d102_cyclic_eq_three_backends() {
    let src = "名 a = []\n追加(a, a)\n名 b = []\n追加(b, b)\n文本：a == b";
    assert_eq!(tree_output(src), b"true".to_vec(), "树");
    assert_eq!(vm_output(src), b"true".to_vec(), "VM");
    let n = compile_src(src);
    let (out1, _out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert_eq!(out1, b"true\n".to_vec(), "原生");
}

/// D102：深比较 1000 层上限——原生显式诊断（非 1000 层以下仍判等）
#[test]
fn d102_deep_eq_cap_native() {
    let deep = "名 a = 1\n循环 i 从 1 到 1200 { a = [a] }\n\
                名 b = 1\n循环 i 从 1 到 1200 { b = [b] }\n文本：a == b";
    let n = compile_src(deep);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 127);
    assert!(out1.is_empty());
    assert!(
        String::from_utf8_lossy(&out2).contains("比较过深（上限 1000 层）"),
        "诊断：{:?}",
        String::from_utf8_lossy(&out2)
    );
}

/// D106：数组/字典同类比大小文案统一——三端同文教学文案（曾原生 die_pair 通用
/// 对名「X 与 X 不能比大小」，树/VM 为教学文案）；混型仍为「X 与 Y 不能比大小」。
#[test]
fn d106_arr_dict_cmp_unified() {
    for (src, msg) in [
        ("文本：[1] < [2]", "数组之间只能判相等"),
        ("文本：{【a】: 1} < {【a】: 2}", "字典之间只能判相等"),
        ("文本：[1] < {【a】: 1}", "数组 与 字典 不能比大小"),
        ("文本：[1] < 1.5", "数组 与 数 不能比大小"),
    ] {
        let n = compile_src(src);
        let (out1, out2, code) = run_emu(&n.img);
        assert_eq!(code, 127, "{}", src);
        assert!(out1.is_empty());
        assert!(
            String::from_utf8_lossy(&out2).contains(msg),
            "{}：{:?}",
            src,
            String::from_utf8_lossy(&out2)
        );
    }
}

/// D106：同类容器比大小文案三端同判——原生 == VM 逐字（含行号尾，D064 辅助复用）
#[test]
fn d106_arr_dict_cmp_three_backends() {
    native_diag_line("文本：[1] < [2]");
    native_diag_line("文本：{【a】: 1} < {【a】: 2}");
    native_diag_line("文本：[1] < {【a】: 1}");
    native_diag_line("文本：[1] < 1.5");
}

/// D108 排序原生围栏（立围栏先于修复——修前应红）：
/// ① 章 V 两题（V01 数值序/原地/返回 空、V02 码点序/别名）原生==树==VM；
/// ② 交换路径靶心：整数且需交换——bu_st 曾跨 rt_sort_cmp 用 rcx，
///    而 INT×INT 路径覆写 rcx（调用者保存），[2,1]/[3,2,1] SIGSEGV；
/// ③ 对照面：浮点（FLT×FLT 不碰 rcx）、已序（不交换）、空/单元素；
/// ④ 混型/同型不可序 die 族（与运算符比较同文）与 argc/类型守卫；
/// ⑤ BIG 跨表征数值序（i64 上界与 BIG 混排）。
#[test]
fn d108_sort_native() {
    // ① 章 V 全题（extract_cases 只抽有意向块者；左栏中文形态）
    let cases: Vec<_> = common::extract_cases()
        .into_iter()
        .filter(|c| c.id.starts_with('V'))
        .collect();
    assert_eq!(cases.len(), 3, "章 V 应提取 3 题（实测 {}）", cases.len());
    for c in &cases {
        native_matches_vm(&c.program);
    }
    // ② 交换路径靶心（rcx 缺陷：整数需交换）
    for src in [
        "名 a = [2, 1]\n排序(a)\n文本：a",
        "名 a = [3, 2, 1]\n排序(a)\n文本：a",
        "名 a = [9, 5, 1, 7, 3]\n排序(a)\n文本：a",
        // 同类交错：小在前、大在后（多次交换）
        "名 a = [1, 9, 2, 8, 3, 7]\n排序(a)\n文本：a",
    ] {
        native_matches_vm(src);
    }
    // ③ 对照面：浮点、已序、空、单元素
    for src in [
        "名 a = [2.5, 1.5]\n排序(a)\n文本：a",
        "名 a = [1.5, 2.5, 0.5]\n排序(a)\n文本：a",
        "名 a = [1, 2, 3]\n排序(a)\n文本：a",
        "名 a = []\n排序(a)\n文本：a",
        "名 a = [7]\n排序(a)\n文本：a",
    ] {
        native_matches_vm(src);
    }
    // ⑤ BIG 跨表征数值序 + 返回值 空 + 别名立见
    native_matches_vm("名 d = [9223372036854775807, 9223372036854775808, 1]\n排序(d)\n文本：d");
    native_matches_vm("名 a = [3, 1]\n名 b = a\n文本：排序(a)\n文本：b");
    // ⑥ D108b 键形（新形必立原生围栏——房规）：稳定＋恰一次＋内置作键
    native_matches_vm(
        "名 项 = [[【a】, 2], [【b】, 1], [【c】, 2]]
排序(项, 函数(p) { 结果 p[1] })
文本：项
名 次数 = 0
函数 键(x) { 次数 += 1  结果 x }
名 数 = [3, 1, 2]
排序(数, 键)
文本：数
文本：次数
名 词 = [【abc】, 【a】, 【bb】]
排序(词, 长度)
文本：词",
    );
    // ⑥b 强保证：键抛错／键混型 → 数组保持调用前状态（副本未写回）
    native_matches_vm(
        "名 项 = [3, 1, 2]
尝试 { 排序(项, 函数(x) { 如果 x == 2 { 错：【不许2】 }  结果 x }) } 接住 (e) { 文本：e }
文本：项
名 混 = [3, 1, 【x】]
尝试 { 排序(混, 函数(x) { 结果 x }) } 接住 (e) { 文本：e }
文本：混",
    );
    // ⑥c 2026-12-18 审查修复：键回调重入改原数组——快照语义（先副本后整体替换），三端同判
    native_matches_vm("名 a = [3, 1, 2]\n函数 k(x) {\n  如果 x == 3 { 追加(a, 99) }\n  结果 x\n}\n排序(a, k)\n文本：a");
    native_matches_vm("名 a = [3, 1, 2]\n函数 k(x) {\n  如果 x == 1 { a[0] = 9 }\n  结果 x\n}\n排序(a, k)\n文本：a");
    native_matches_vm("名 b = [20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]\n函数 k(x) {\n  如果 x == 20 { 追加(b, 99) }\n  结果 x\n}\n排序(b, k)\n文本：长度(b)\n文本：b[0]\n文本：b[19]");
    // ④ die 族：argc/类型/混型/同型不可序（与运算符比较同文）
    native_diag("文本：排序()", "排序 需要 1 个参数：排序(数组)");
    native_diag(
        "文本：排序([1], 排序, 3)",
        "排序 最多 2 个参数：排序(数组) 或 排序(数组, 键函数)",
    );
    // D108b：2 参合法化后，第二参数类型成为新防线
    native_diag("文本：排序([1], 2)", "排序的第二参数需要是函数，得到 数");
    native_diag("文本：排序(1)", "排序的第一参数需要是数组，得到 数");
    native_diag("文本：排序(【s】)", "排序的第一参数需要是数组，得到 文字");
    native_diag("文本：排序([1, 【a】])", "数 与 文字 不能比大小");
    native_diag("文本：排序([[1], [2]])", "数组之间只能判相等");
    native_diag("文本：排序([{【a】: 1}, {【b】: 2}])", "字典之间只能判相等");
    native_diag("文本：排序([真, 假])", "真假值只能判相等");
    native_diag("文本：排序([空, 1])", "空 不能参与比较");
}

/// D121：排序算法升级——n>16 走「16 分块插入＋自底向上归并」（bum_k/bum_n 族）。
/// 既有 d108 围栏全 ≤16 元素（插入路径），merge 路径零覆盖——本围栏补齐：
/// 规模案（40K 随机，模拟器燃料充足）＋键形归并（稳定性在大数组可观测）＋
/// INT/FLT/BIG 混型归并＋全等退化＋降序最坏形。排序是纯函数：期望值由 VM
/// 实跑定影一次，三端逐字（native_matches_vm 三端互证——结果差异即实现错）。
#[test]
fn d121_sort_merge_native() {
    // ① 规模案：40K 随机（设种子 LCG 确定性生成）；首/尾/校验和三锚
    let case40k = "设种子(42)\n名 a = []\n循环 i 从 1 到 40000 {\n  追加(a, 随机(0, 999999))\n}\n排序(a)\n文本：a[0]\n文本：a[39999]\n名 h = 0\n名 i = 1\n循环 x 于 a {\n  h = 位异或(h, 位与(x + i, 4294967295))\n  h = (h * 16777619) % 4294967296\n  i += 1\n}\n文本：h";
    native_matches_vm(case40k);
    // ①b 期望值钉死（VM 实跑定影——首 4、尾 999956、校验和 428104492）
    let n = compile_src(case40k);
    let (out, _, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert_eq!(
        String::from_utf8_lossy(&out),
        "4\n999956\n428104492\n",
        "40K 归并排序期望值（VM 定影）"
    );
    // ② 键形归并（40 元素，键 i%7 大量同键——稳定＝同键保出现先后）
    let casekey = "名 项 = []\n循环 i 从 1 到 40 {\n  追加(项, [i % 7, i])\n}\n排序(项, 函数(p) { 结果 p[0] })\n文本：项";
    native_matches_vm(casekey);
    // ②b 稳定性逐字钉（同键 0 组按出现序 7..35——VM 定影）
    let n2 = compile_src(casekey);
    let (out2, _, code2) = run_emu(&n2.img);
    assert_eq!(code2, 0);
    assert_eq!(
        String::from_utf8_lossy(&out2),
        "[[0, 7], [0, 14], [0, 21], [0, 28], [0, 35], [1, 1], [1, 8], [1, 15], [1, 22], [1, 29], [1, 36], [2, 2], [2, 9], [2, 16], [2, 23], [2, 30], [2, 37], [3, 3], [3, 10], [3, 17], [3, 24], [3, 31], [3, 38], [4, 4], [4, 11], [4, 18], [4, 25], [4, 32], [4, 39], [5, 5], [5, 12], [5, 19], [5, 26], [5, 33], [5, 40], [6, 6], [6, 13], [6, 20], [6, 27], [6, 34]]\n",
        "键形归并稳定性（VM 定影）"
    );
    // ③ INT/FLT/BIG 混型归并（32 元素——数值序跨表征，cmp 精确序全路由）
    native_matches_vm(
        "名 a = [3.5, 2, 10, -1, 7, 0.5, 9223372036854775808, 1, 3, 2.5, -7, 100, 100000000000000000000, 0, -0.5, 8, 6.25, 42, -100000000000, 5, 4, 2.75, 11, -3, 9, 12, 0.25, 20, -11, 13, 7.5, 3]\n排序(a)\n文本：a",
    );
    // ④ 全等退化（20 元素同值——归并恒取左，结果原序）
    native_matches_vm(
        "名 a = 列(5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5)\n排序(a)\n文本：a",
    );
    // ⑤ 降序最坏形（33 元素——两整块+零头，块插入与多轮归并全覆盖）
    native_matches_vm("名 a = []\n循环 i 从 1 到 33 { 追加(a, 34 - i) }\n排序(a)\n文本：a");
    // ⑥ n=17（新路径最小形：一块 16+一块 1）
    native_matches_vm("名 a = []\n循环 i 从 1 到 17 { 追加(a, 18 - i) }\n排序(a)\n文本：a");
}

/// D114：取整 结果表征三端一致（H4 表征债围栏）。原生 bu_rnf 曾恒返 TAG_FLT：
/// 类型名同为「数」、整值浮点打印省 .0，故全部既有围栏（含 F02 题面）看不见；
/// 破口只在下游要求整数 tag 的内置——位运算族/左移/字符 原生 die、VM 正常。
/// 反向锚：超 i64 域走 rt_big_from_f64 精确 BIG（正负两侧）。
#[test]
fn d114_round_tag_native() {
    native_matches_vm("文本：类型(取整(2.5))");
    native_matches_vm("文本：位与(取整(2.5), 1)");
    native_matches_vm("文本：位与(取整(3.5), 1)");
    native_matches_vm("文本：位反(取整(-0.5))");
    native_matches_vm("文本：左移(取整(2.5), 3)");
    native_matches_vm("文本：取整(-0.5)");
    native_matches_vm("文本：取整(2.5) + 1");
    native_matches_vm("文本：取整(1e20)");
    native_matches_vm("文本：取整(-1e20)");
}

/// D116：保留 负整数/负 BIG 路径（neg 旗跨 rt_big_* 链的存活）。
/// 原生 bu_ke 曾把 neg 旗放在 rdx 跨 rt_big_from_i64/rt_pow_bin/rt_big_mul/
/// rt_big_to_str——链上 helper 皆改写 rdx（「隐式寄存器存活不是契约」，D113
/// 实参偏移同族）：负号全丢、保留(0, 2) 反得 -0.00。F01 白名单只钉 FLT 负数
/// （rt_fixed_flt 自持符号位）与正整数（该值垃圾恰为 0＝假绿）——审计①
/// 「帧/寄存器纪律」的消费侧锚：负值走 rdx 垃圾四形态（小值 1／大值 2／零 0／
/// 链尾 memcpy 残值），n 域两端与 0 位一并钉死。
#[test]
fn d116_keep_neg_native() {
    native_matches_vm("文本：保留(5, 2)");
    native_matches_vm("文本：保留(-5, 2)");
    native_matches_vm("文本：保留(5000000000, 2)");
    native_matches_vm("文本：保留(-5000000000, 2)");
    native_matches_vm("文本：保留(0, 2)");
    native_matches_vm("文本：保留(123456789012345678901234567890, 2)");
    native_matches_vm("文本：保留(-123456789012345678901234567890, 2)");
    native_matches_vm("文本：保留(3000000000, 0)");
    native_matches_vm("文本：保留(-3000000000, 0)");
}

/// D117 审计②：大数族进位与符号（消费侧锚——全绿面定影，原生==VM==树逐字）。
/// 覆盖：D028 恒等式四象限（BIG 域）、肢边界（(2^32−1)²/2^128/借位/清零零符号）、
/// ±2^63 界无缝升格、from_f64 次正规与巨数、to_f64 最短往返、负号巨印、
/// 下划线 BIG 解析、19567 位 Knuth 除法硬路径恒等式；预期 die 案＝BIG 出
/// 位运算 i64 域（D058 契约，取整(-1e308) 为 309 位 BIG）。
#[test]
fn d117_bignum_edges_native() {
    native_matches_vm(
        "名 a = 123456789012345678901234567890
名 b = 987654321
名 na = -a
名 nb = -b
文本：b * (a // b) + a % b == a
文本：b * (na // b) + na % b == na
文本：nb * (a // nb) + a % nb == a
文本：nb * (na // nb) + na % nb == na
文本：na % b > 0
文本：a % nb < 0
文本：na // b < 0
文本：2 * (-a // 2) + -a % 2 == -a",
    );
    native_matches_vm(
        "名 m = 4294967295
名 p = 18446744073709551616
文本：m * m
文本：p * p
文本：p - p
文本：(p - p) * -5
文本：p + p - p - p
文本：0 - p
文本：p * -1
文本：9223372036854775807 + 1
文本：9223372036854775808 - 1
文本：-9223372036854775808 - 1
文本：-9223372036854775808 * -1
文本：p - p == 0",
    );
    native_matches_vm(
        "函数 阶乘(n) {
  如果 n <= 1 { 结果 1 }
  结果 n * 阶乘(n - 1)
}
文本：取整(5e-324)
文本：取整(-5e-324)
文本：位与(取整(5e-324), 1)
文本：9007199254740993 + 0.0
文本：长度(转字(2^100 + 0.0))
文本：-(2^100) + 0.0 < 0
文本：长度(转字(阶乘(30)))
文本：阶乘(30) == 文转数(【265252859812191058636308480000000】)
文本：-阶乘(30) < 0
文本：文转数(【1_234_567_890_123_456_789_012_345_678_900】)
文本：长度(转字(2^65000))
文本：长度(转字(2^65000 // 1000000007))
文本：1000000007 * (2^65000 // 1000000007) + 2^65000 % 1000000007 == 2^65000",
    );
    native_diag(
        "文本：位与(取整(-1e308), 1)",
        "位与 的参数需要 64 位内的整数",
    );
}

/// D118 审计③：标签机重定义硬检查的行为锚——Em::label 曾静默覆写（ds_lp 死函
/// 回跳被活函劫持的机制温床），本批改为 panic；且当场擒获活体：lsd/lsd1/lsd2
/// 三族共享数字前缀，lsd1{5} 与 lsd{15} 拼接同名——防御死块互劫（RangeChk 前置
/// 使其不可达故测试全绿）。修＝lsda/lsdb 改名去歧义＋双侧（Em/立标）重定义显式停。
#[test]
#[should_panic(expected = "标签重复定义")]
fn d118_label_dup_panics() {
    let mut m = tansnow::native::runtime::Em::new();
    m.label("d118_dup_probe");
    m.label("d118_dup_probe");
}

/// D118 审计③：常量池/静态串表动态消费锚——12 类互异诊断（前缀高度相似、
/// 长度各异）逐一接住打印（rodata 去重与描述符偏移的完整性＝消息逐字不串），
/// 加浮点常量邻接面（低位差一ubit 的相邻字面量与次正规/巨数——k 池相邻槽
/// 不互踩）。三端逐字对拍即机器裁决。
#[test]
fn d118_static_consts_native() {
    native_matches_vm(
        "尝试 { 长度(1, 2) } 接住 (e) { 文本：e }
尝试 { 文本：1 + 【文】 } 接住 (e) { 文本：e }
尝试 { 循环 x 于 5 { } } 接住 (e) { 文本：e }
尝试 { 名 x = 1 名 x = 2 } 接住 (e) { 文本：e }
尝试 { 文本：未定义名 } 接住 (e) { 文本：e }
尝试 { 文转数(【abc】) } 接住 (e) { 文本：e }
尝试 { 名 a = [1] 文本：a[5] } 接住 (e) { 文本：e }
尝试 { 名 d = {} 文本：d[【k】] } 接住 (e) { 文本：e }
尝试 { 文本：1/0 } 接住 (e) { 文本：e }
尝试 { 弹出([]) } 接住 (e) { 文本：e }
尝试 { 文本：段(【a】, 0, 5) } 接住 (e) { 文本：e }
尝试 { 文本：真 且 1 } 接住 (e) { 文本：e }",
    );
    native_matches_vm(
        "文本：0.1 + 0.2
文本：0.1 + 0.7
文本：1.0000000000000002
文本：1.0000000000000004
文本：2.2250738585072014e-308
文本：5e-324
文本：1.7976931348623157e308
文本：9007199254740993.0
文本：1e15 + 0.1",
    );
}

/// D119：段 空区间律原生面（native==VM==树逐字；空行经 D115 行数口径保留）。
/// 燃料行号围栏在 regressions（燃料计是 VM 概念——原生无燃料、树无步数）。
#[test]
fn d119_seg_empty_native() {
    native_matches_vm(
        "文本：段(【abc】, 1, 0)
文本：段(【abc】, 3, 2)
文本：长度(段(【abc】, 2, 1))
文本：长度(段(【abc】, 1, 0))",
    );
    native_diag("文本：段(【abc】, 4, 2)", "段 越界：4..2（长度 3）");
    native_diag("文本：段(【】, 0, 0)", "段 越界：0..0（长度 0）");
}

/// D115 审计：零/弱覆盖内置的原生面补齐（大写/小写/位异或/位或/转码）。
/// 覆盖率测绘显示这五件在原生套件里几乎无锚——ASCII 域变换、位运算负数与
/// i64::MIN 边界、码点三域（1/3/4 字节）都是「打印面同形」的易漏区。
#[test]
fn d115_uncovered_builtins_native() {
    native_matches_vm("文本：大写(【aBc 你好 XYz】)");
    native_matches_vm("文本：小写(【AbC 你好 XyZ】)");
    native_matches_vm("文本：大写(【】)");
    native_matches_vm("文本：小写(【】)");
    native_matches_vm("文本：大写(【123!@#】)");
    native_matches_vm("文本：小写(【ÀÉÎ】)");
    native_matches_vm("文本：大写(【ß】)");
    native_matches_vm("文本：位异或(12, 10)");
    native_matches_vm("文本：位异或(-1, 0)");
    native_matches_vm("文本：位异或(0, -1)");
    native_matches_vm("文本：位异或(-5, -3)");
    native_matches_vm("文本：位异或(9223372036854775807, -1)");
    native_matches_vm("文本：位异或(-9223372036854775808, -1)");
    native_matches_vm("文本：位或(-1, 0)");
    native_matches_vm("文本：位或(-5, 3)");
    native_matches_vm("文本：位或(9223372036854775807, 1)");
    native_matches_vm("文本：转码(【A】)");
    native_matches_vm("文本：转码(【中】)");
    native_matches_vm("文本：转码(【😀】)");
    // 多字符 → 三端同 die（错误路径，走 native_diag 而非成功路径对拍）
    native_diag("文本：转码(【😀中A】)", "单字符");
    native_diag("文本：转码(【】)", "单字符");
    native_diag("文本：转码(1)", "需要是文字");
}

/// D115 审计：数值边界三端对拍——i64::MIN 的除法/取余（溢出语义）、BIG 跨域、
/// 浮点零与负零。这类点「打印面同形」的风险最高（H4 即此族）。
#[test]
fn d115_numeric_edges_native() {
    native_matches_vm(
        "尝试 { 文本：-9223372036854775808 // -1 } 接住 (e) { 文本：【E】 + 转字(e) }",
    );
    native_matches_vm(
        "尝试 { 文本：-9223372036854775808 % -1 } 接住 (e) { 文本：【E】 + 转字(e) }",
    );
    native_matches_vm(
        "尝试 { 文本：-9223372036854775808 / -1 } 接住 (e) { 文本：【E】 + 转字(e) }",
    );
    native_matches_vm(
        "尝试 { 文本：9223372036854775808 // -1 } 接住 (e) { 文本：【E】 + 转字(e) }",
    );
    native_matches_vm("尝试 { 文本：1 // 0 } 接住 (e) { 文本：【E】 + 转字(e) }");
    native_matches_vm("尝试 { 文本：1 % 0 } 接住 (e) { 文本：【E】 + 转字(e) }");
    native_matches_vm("尝试 { 文本：1.0 // 0 } 接住 (e) { 文本：【E】 + 转字(e) }");
    native_matches_vm("尝试 { 文本：1.0 % 0 } 接住 (e) { 文本：【E】 + 转字(e) }");
    native_matches_vm("尝试 { 文本：-0.0 // 1 } 接住 (e) { 文本：【E】 + 转字(e) }");
    native_matches_vm("尝试 { 文本：0.0 / 0.0 } 接住 (e) { 文本：【E】 + 转字(e) }");
    native_matches_vm("文本：(-9223372036854775808) * -1");
    native_matches_vm("文本：(-9223372036854775808) - 1");
    native_matches_vm("文本：9223372036854775807 + 1");
    native_matches_vm("文本：类型(9223372036854775807 + 1)");
    native_matches_vm("文本：2 ^ 63");
    native_matches_vm("文本：0 - 2 ^ 63");
    native_matches_vm("文本：(-2) ^ 63");
    native_matches_vm("文本：(-2) ^ 64");
    native_matches_vm("文本：1e-320 * 0.5");
    native_diag("文本：1e308 + 1e308", "浮点结果溢出");
    native_diag("文本：1e308 * 10", "浮点结果溢出");
    native_matches_vm("文本：5 % 3");
    native_matches_vm("文本：-5 % 3");
    native_matches_vm("文本：5 % -3");
    native_matches_vm("文本：-5 % -3");
    native_matches_vm("文本：-5 // 3");
    native_matches_vm("文本：5 // -3");
    native_matches_vm("文本：-5.5 % 3");
    native_matches_vm("文本：-5.5 // 3");
}

/// D115 审计：容器/切片边界的错误路径逐字对拍（文案＋行号）。
/// 负索引、off-by-one、空容器三类是最容易三端分叉的地方。
#[test]
fn d115_container_edges_native() {
    native_matches_vm("名 a = [1, 2, 3]\n文本：a[-3]");
    native_matches_vm("名 a = [1, 2, 3]\n文本：a[-1]");
    native_matches_vm("文本：段(【abc】, 0, 2)");
    native_matches_vm("文本：是空({})");
    native_matches_vm("文本：长度(【】)");
    native_matches_vm("文本：长度([])");
    native_matches_vm("文本：段(【abc】, 1, 1)");
    native_diag_line("名 a = [1, 2, 3]\n文本：a[-4]");
    native_diag_line("名 a = [1, 2, 3]\n文本：a[3]");
    native_diag_line("文本：段(【abc】, 2, 0)");
    native_diag_line("文本：段(【abc】, 0, 3)");
    native_diag_line("文本：段(【】, 0, 0)");
    native_diag_line("文本：段(【abc】, -1, 1)");
    native_diag_line("文本：弹出([])");
    native_diag_line("名 d = {}\n文本：d[【k】]");
}

/// D115 审计：码点边界（代理区/上界）与行界律（D065：空串零行、尾终止符不产空行）。
#[test]
fn d115_codepoint_and_lines_native() {
    native_matches_vm("文本：长度(字符(0))");
    native_matches_vm("文本：字符(1114111)");
    native_diag_line("文本：字符(55296)");
    native_diag_line("文本：字符(1114112)");
    native_diag_line("文本：字符(-1)");
    native_matches_vm("文本：长度(拆行(【】))");
    native_matches_vm("文本：长度(拆行(【a\\n】))");
    native_matches_vm("文本：长度(拆行(【\\n】))");
    native_matches_vm("文本：长度(拆行(【a\\nb】))");
    native_matches_vm("文本：长度(拆行(【\\n\\n】))");
    native_matches_vm("文本：引(【a\\nb】)");
    native_matches_vm("文本：引(【\"q\"】)");
    native_matches_vm("文本：引(【\\\\】)");
    native_matches_vm("文本：连接([【a】, 【b】], 【】)");
    native_matches_vm("文本：连接([], 【,】)");
    native_diag_line("文本：切分(【abc】, 【】)");
    native_matches_vm("文本：切分(【】, 【,】)");
}

/// D112（回审 F3）：Int^Int est 围栏 bits 计数曾从 64 倒数（得 64−bitlen）——
/// 2^65000 假拒（62×65000/4=1,007,500>1e6，真 est 32,500）、(10^10)^120000
/// 假受（30×120000/4=900,000<1e6，真 1,020,000）后 O(n²) 肢算 30 秒超时。
/// 改正数后与 VM 同判（ops.rs 真 bitlen）。镜像 cgen.tsnow 同批（三轮换种收敛）。
#[test]
fn d112_pow_est_guard() {
    // 假拒侧（修复靶）：2^65000 → 19567 位，与 VM 逐字同
    let n = compile_src("名 x = 2 ^ 65000\n文本：长度(转字(x))");
    let (out1, _out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert_eq!(String::from_utf8_lossy(&out1).trim(), "19567");
    // 假受侧（修复靶）：真 est 1,020,000 > 1e6 → 同栏 die（rt_die exit 127）
    native_diag("名 x = (10 ^ 10) ^ 120000\n文本：1", "结果过大");
    // 栏内小例仍活：(3^20)^1000 → est 21×1000/4 ≪ 1e6 → 3^20000 = 9,543 位
    let n = compile_src("名 x = (3 ^ 20) ^ 1000\n文本：长度(转字(x))");
    let (out1, _out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert_eq!(String::from_utf8_lossy(&out1).trim(), "9543");
}

/// D125（D124 fuzz 实锤的差分分歧——原生端到端围栏）：
/// ①纯下标赋值的容器性检查随写执行（右值先于检查求值——VM/原生 IndexSet 同律）；
/// ②块级提升槽复位：循环体内块级函数每轮「声明行执行前」引用＝空（编译器
///   块入口 LoadNull 复位——曾跨轮泄漏读上一轮的函数）；
/// ③行号随帧走：调用返回后语句中段的 die 报调用方语句行（rt_call 存取
///   CurLine——曾报被调函数体末行）。
#[test]
fn d125_fuzz_divergence_native() {
    // ① 时机与消息族
    native_matches_vm("名 a = 5\n尝试 { a[0] = 长度(a) } 接住 (e) { 文本：e }");
    native_matches_vm("名 a = 5\n尝试 { a[0] = 1 } 接住 (e) { 文本：e }");
    native_matches_vm("名 a = 5\n尝试 { a[0] += 长度(a) } 接住 (e) { 文本：e }");
    native_matches_vm("尝试 { q[0] = 长度(1) } 接住 (e) { 文本：e }");
    native_diag("名 a = 5\na[0] = 1", "只有数组/字典能下标赋值");
    // ② 提升槽跨轮（三轮全空——不泄漏）＋声明行后可用
    native_matches_vm(
        "名 a = [1, 2, 3]\n循环 x 于 a {\n  尝试 {\n    文本：音二(9)\n    文本：音一(9)\n  } 接住 (e) {\n    文本：【接：{e}】\n  }\n  函数 音二(甲, 乙 = 0) {\n    结果 甲 + 乙\n  }\n  文本：音二(7)\n}",
    );
    native_matches_vm("如果 真 {\n  函数 音三(甲) {\n    结果 甲\n  }\n  文本：音三(3)\n}");
    // ③ 行号随帧（语句中段 die 报调用方语句行——非被调体末行）
    native_diag(
        "函数 音三(乙) {\n  结果 查找(【 hi 】, 【z9】) * 3 + 5\n}\n名 f = 音三\n文本：音三(f) >= 是空(f) <= 转字(ab)",
        "是空 的参数需要容器，得到 函数（第 5 行）",
    );
}

/// D127（B1 闭包计数面 fuzz 实锤——原生端到端围栏）：无名函数值打印形
/// 空格只随名走——value.rs 单一事实源：有名〈函数 名〉，无名〈函数〉（四码点）。
/// 原生 rt_fn_to_str 曾无名也搬全前缀（含尾空格）→〈函数␠〉五码点，
/// 转字长度与 D034 打印形两端分裂；段越界消息长度字段实锤（长跑抽样网）。
#[test]
fn d127_fn_repr_native() {
    // 无名闭包：转字四码点＋打印形；调用后仍是闭包（打印形不随调用变）
    native_matches_vm(
        "函数 音二() {\n  名 n = 0\n  结果 函数() {\n    n += 1\n    结果 n\n  }\n}\n名 f = 音二()\n文本：长度(转字(f))\n文本：转字(f)\n文本：f()\n文本：长度(转字(f))",
    );
    // 有名函数：〈函数 名〉七码点形态
    native_matches_vm("函数 有名() { 结果 1 }\n文本：转字(有名)\n文本：长度(转字(有名))");
    // 容器 repr 路径（rt_repr_len FN 臂复用 rt_fn_to_str）：数组内两形态同拍
    native_matches_vm(
        "函数 音二() {\n  结果 函数() { 结果 1 }\n}\n函数 有名() { 结果 2 }\n名 a = [音二(), 有名]\n文本：a\n文本：长度(转字(a))",
    );
}

/// 软三端对拍（D126 立形——文件级提取供 D126/D129 两代测试共用）：
/// 树/VM 基线先行（含 die 文案与行号逐字），原生按既定诊断面对齐——成功比
/// stdout 逐字；die 比剥前缀核心文（「运行时错误：」vs「原生运行时：」，
/// 行号随帧——D125）＋die 前部分 stdout。
fn fuzz_native_cmp(src: &str) {
    fuzz_native_cmp_path(src, None)
}

/// D223：路径版——`Some(p)` 时词法/编译走 `lex_in`（模块形导入物化）。
fn fuzz_native_cmp_path(src: &str, path: Option<&str>) {
    let lexed = match path {
        Some(p) => lexer::lex_in(src, p).unwrap_or_else(|d| panic!("词法（生成器病）: {}", d)),
        None => lexer::lex(src).unwrap_or_else(|d| panic!("词法（生成器病）: {}", d)),
    };
    let stmts = parser::parse(&lexed.toks, &lexed.lines, &lexed.cols)
        .unwrap_or_else(|d| panic!("语法（生成器病）: {}", d));
    let (tout, terr, vout, verr) = tansnow::interp::with_big_stack(move || {
        let mut t = tansnow::interp::Interp::new();
        let terr = t.run(&stmts).err().map(|d| d.to_string());
        let fp = bytecode::compile(&stmts);
        let mut vout = vec![];
        // D212：VM 诊断随 trace 组走（原生块面按 trace 独立重建——twin 钉）
        let verr = vm::run(&fp, &mut vout).err().map(|d| (d.to_string(), d.trace));
        (t.out, terr, vout, verr)
    });
    let base = |o: &Vec<String>, e: Option<&str>| {
        let mut l = o.clone();
        if let Some(e) = e {
            l.push(e.to_string());
        }
        l.join("\n")
    };
    assert_eq!(
        base(&tout, terr.as_deref()),
        base(&vout, verr.as_ref().map(|(s, _)| s.as_str())),
        "树/VM 基线"
    );
    let n = compile_src_at(src, path);
    let (out1, out2, code) = run_emu(&n.img);
    let partial = {
        let mut w = vout.join("\n").into_bytes();
        if !vout.is_empty() {
            w.push(b'\n');
        }
        w
    };
    match verr.as_ref() {
        None => {
            assert_eq!(
                code,
                0,
                "原生退出码；stderr={:?}",
                String::from_utf8_lossy(&out2)
            );
            assert!(
                out2.is_empty(),
                "原生 stderr：{:?}",
                String::from_utf8_lossy(&out2)
            );
            assert_eq!(out1, partial, "原生 stdout");
        }
        Some((dmsg, vtrace)) => {
            assert_eq!(
                code,
                127,
                "原生 die 退出码；stdout={:?}",
                String::from_utf8_lossy(&out1)
            );
            assert_eq!(out1, partial, "die 前部分 stdout");
            let vcore = dmsg.strip_prefix("运行时错误：").unwrap_or(dmsg);
            let ntext = String::from_utf8_lossy(&out2).to_string();
            let ntext = ntext.strip_suffix('\n').unwrap_or(&ntext);
            let ncore = ntext.strip_prefix("原生运行时：").unwrap_or(ntext);
            // D212：头行＋块两面分比（块按 vtrace 独立重建）
            let (head, block) = match ncore.find("\n调用栈（内→外）：") {
                Some(i) => (&ncore[..i], Some(&ncore[i..])),
                None => (ncore, None),
            };
            assert_eq!(head, vcore, "die 诊断核心文逐字");
            assert_eq!(
                block,
                Some(trace_block_of(vtrace).as_str()),
                "die 调用栈块 != VM trace；源=
{}",
                src
            );
        }
    }
}

/// D126-A1：差分 fuzz 的原生抽样（tests/fuzz.rs 生成器共享——三端随机网）。
#[test]
fn d126_fuzz_native_sampling() {
    for i in 0..120u64 {
        let seed = 60_000_000 + i;
        let src = fuzz_gen::gen_program(&mut fuzz_gen::Rng(seed));
        fuzz_native_cmp(&src);
    }
}

/// D126-A1 长跑：600 案原生抽样（#[ignore]）。
#[test]
#[ignore = "D126-A1 长跑：600 案原生抽样（手动跑）"]
fn d126_fuzz_native_sampling_long() {
    for i in 0..600u64 {
        let seed = 60_100_000 + i;
        if std::env::var_os("TANSNOW_FUZZ_TRACE").is_some() {
            eprintln!("seed {}", seed);
        }
        let src = fuzz_gen::gen_program(&mut fuzz_gen::Rng(seed));
        let r = std::panic::catch_unwind(|| fuzz_native_cmp(&src));
        if r.is_err() {
            panic!("seed {} 原生分歧\n── 程序 ──\n{}", seed, src);
        }
    }
}

/// D129-MR2 原生面：死语句追加变体（oracle-free——尾追加必然安全零输出语句，
/// 输出逐字同；全局槽数/堆几何随死语句数变化——D128 堆踩场类常驻网）。
/// 120 案：原程序＋两种追加形各拍一轮。
#[test]
fn d129_metamorphic_native() {
    const DEAD: [&str; 2] = ["名 壹五 = 1 + 1\n", "名 壹四 = 长度(【ab】)\n"];
    for i in 0..120u64 {
        let seed = 60_200_000 + i;
        let src = fuzz_gen::gen_program(&mut fuzz_gen::Rng(seed));
        fuzz_native_cmp(&src);
        let mut p2 = src.clone();
        p2.push_str(DEAD[(seed % 2) as usize]);
        fuzz_native_cmp(&p2);
        let mut p3 = p2.clone();
        p3.push_str(DEAD[((seed + 1) % 2) as usize]);
        fuzz_native_cmp(&p3);
    }
}

/// D128（C2 字典面 fuzz 实锤——原生端到端围栏）：rt_fixed_place 曾违反
/// rt_str_new 家规（返 bytes；产串 helper 须返 bytes−16）——游标落 bytes+16
/// ＝下一块 bump，内容被下一次分配（容器头 rc=1）踩成 01 00 00；假对象读回
/// （len@bytes+8、bytes@bytes+16）单次自洽故「直印/存局即印」假绿，容器再现
/// 即暴露。围栏锁三型数值通路×容器几何（含「结果后再分配」踩场与嵌套容器）。
#[test]
fn d128_keep_container_native() {
    // 直取三型（FLT/INT/BIG）进字典字面量——曾 FLT 全坏、INT 同坏（WSL 行对齐假象）
    native_matches_vm(
        "名 d = {【甲】: 保留(4.0, 1), 【乙】: 保留(4, 1), 【丙】: 保留(2 ^ 100, 2)}\n文本：d",
    );
    // 存局部/全局再入容器（fuzz seed 60100381 形）
    native_matches_vm("名 s = 保留(4.0, 1)\n名 d = {【甲】: s}\n文本：d\n文本：s");
    native_matches_vm("名 s = 保留(2.5, 0)\n名 a = [s, 保留(1.0, 2)]\n文本：a");
    // 「结果后再分配」踩场：结果与 repr 之间隔一次容器分配（字典/数组两形）
    native_matches_vm("名 s = 保留(3.5, 1)\n名 d = {}\nd[【甲】] = s\n文本：d\n文本：s");
    // 嵌套容器（数组裹保留串再入字典——repr 两层下潜）
    native_matches_vm(
        "名 d = {【甲】: [保留(4.0, 1), 保留(2.5, 1)]}\n文本：d\n文本：长度(转字(d))",
    );
}

/// D130（第 45/46 对内置 断言/断言等——原生端到端围栏）：恒激活、失败 die 码
/// 「断言失败」、双值并印嵌套打印形、== 同语义（混型精确判等/容器全等/空参与
/// die 逐字/类型与个数 die 族）。镜像经换种 twin＋全链真跑背书。
#[test]
fn d130_assert_native() {
    // 成功形：1 参/表达式条件/容器全等/混型精确判等（2==2.0——rt_scalar_eq 混型路径）
    native_matches_vm("断言(真)\n断言(1 == 1)\n断言等([1, 2], [1, 2])\n文本：断言等(2, 2.0)");
    // 失败形：裸/带消息/双值并印（文字带引号——repr nested 形）
    native_matches_vm("尝试 {\n  断言(1 == 2)\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}");
    native_matches_vm(
        "尝试 {\n  断言(假, 【自定义消息】)\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}",
    );
    native_matches_vm("尝试 {\n  断言等(【a】, 1)\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}");
    native_matches_vm(
        "尝试 {\n  断言等(2.5, 2, 【两值并印】)\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}",
    );
    // 空 参与 → D037 长文逐字（码 空参与——非 断言失败）
    native_matches_vm("尝试 {\n  断言等(空, 1)\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}");
    // 类型/个数 die 族（消息惰性——真条件不评估消息参，Rust/Python 先例 D130）
    native_diag("断言(1)", "断言 的条件必须是真假值，得到 数");
    native_matches_vm("文本：断言(真, 2)");
    native_diag("断言(假, 2)", "断言 的消息需要是文字，得到 数");
    native_diag("断言等(1, 2, 3)", "断言等 的消息需要是文字，得到 数");
}

/// D288：断言等 argc 下界与 VM 对齐——argc=1 曾因 test/jne（只判零/非零）
/// 误走「最多 3 个」；VM builtins.rs 判 <2 →「需要 2 或 3 个」。三形对拍。
#[test]
fn d288_assert_eq_argc_low_native() {
    native_matches_vm("尝试 {\n  断言等(1)\n} 接住 (e) {\n  文本：e\n}");
    native_matches_vm("尝试 {\n  断言等()\n} 接住 (e) {\n  文本：e\n}");
    native_matches_vm("尝试 {\n  断言等(1, 2, 3, 4)\n} 接住 (e) {\n  文本：e\n}");
}

/// D131 did-you-mean（原生面——建议编译期组入 guard_defined 消息，与树/VM
/// 运行期建议逐字同）：命中/单字符门/阈值界/前向引用一致四形。
/// die 面走 接住包裹（成功路径逐字）＋裸 die（native_diag 全核心文）。
#[test]
fn d131_suggest_native() {
    // 命中：2 字名 d=1 → 最接近的内置：长度
    native_matches_vm("尝试 {\n  文本：长读\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}");
    // 前向引用一致：定义在后同样建议（无条件建议形——三端静态视野差异的消解）
    native_matches_vm(
        "尝试 {\n  文本：查找数\n} 接住 (e, 码) {\n  文本：【{码}|{e}】\n}\n名 查找数 = 1",
    );
    // 单字符名不建议（`_`/甲 类噪声门）＋阈值界：2 字名 d=2 不建议（山梦）
    native_diag("文本：甲", "未定义的变量：甲（第 1 行）");
    native_diag("文本：山梦", "未定义的变量：山梦（第 1 行）");
    // 5 字名 d=2 建议（裸 die 全核心文含建议尾）
    native_diag(
        "文本：写文件名",
        "未定义的变量：写文件名——最接近的内置：写文件（第 1 行）",
    );
}

/// D167：`个参数` 规则收窄——原生「第一个参数」型类型错码＝参数类型
/// （D107 码按类别；原生表经 错误文.码规则串 随种子同步）。
#[test]
fn d167_arg_type_code_native() {
    native_matches_vm("尝试 { 追加(0, 0) } 接住 (e, 码) { 文本：码 }");
    native_matches_vm("尝试 { 弹出(0) } 接住 (e, 码) { 文本：码 }");
    native_matches_vm("尝试 { 长度(1, 2) } 接住 (e, 码) { 文本：码 }");
}

/// D169：语句位调用受体＝完整后缀链——原生面同批（与树/VM 逐字）。
/// 曾把下标链丢回裸名（`f[0](1)` 实为 `f(1)`）；赋值/复合赋值受体不变。
#[test]
fn d169_stmt_place_call_native() {
    native_matches_vm("函数 打(x) { 文本：【值{x}】 结果 0 }\n名 a = 列(打)\na[0](7)");
    native_matches_vm("名 d = {【k】: 函数() { 文本：【典调】 结果 0 }}\nd[【k】]()");
    native_matches_vm("函数 打(x) { 文本：【值{x}】 结果 0 }\n名 a = 列(列(打))\na[0][0](5)");
    native_matches_vm("名 a = [1, 2]\na[1]");
    native_matches_vm("名 a = [1, 2]\na[0] = 9\na[1] += 3\n文本：a");
}

/// D170：写错流 原生面——stderr 字节内容用模拟器 out2 直接钉（tiku 见不到
/// stderr）。raw 语义：内容原样（含其中 \n），不补换行；stdout 零污染；
/// 类型错 exit 127＋诊断。==树==VM（stdout 面）同批。
#[test]
fn d170_write_stderr_native() {
    let n = compile_src("写错流(【abc\\n】)");
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(out1.is_empty());
    assert_eq!(out2, b"abc\n");
    let n = compile_src("写错流(【a\\nb\\n】)");
    let (_out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert_eq!(out2, b"a\nb\n");
    let n = compile_src("写错流(【no newline】)");
    let (_out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert_eq!(out2, b"no newline");
    let n = compile_src("写错流(【e】)\n文本：1");
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert_eq!(out1, b"1\n");
    assert_eq!(out2, b"e");
    let n = compile_src("写错流(1)");
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 127);
    assert!(out1.is_empty());
    let msg = String::from_utf8_lossy(&out2);
    assert!(
        msg.contains("原生运行时：写错流 的参数需要是文字，得到 数"),
        "{:?}",
        msg
    );
}

/// D171：日志库原生面——行() 纯函数（固定秒）拼写错流＝stderr 字节可钉；
/// 真钟便利件（时钟()）只做结构锚（行数＋级名后缀）——模拟器时钟为真实时钟。
#[test]
fn d171_log_library_native() {
    let src = concat!(
        "库 日志 = 【库/日志.tsnow】\n",
        "写错流(日志.行(1765432100, 日志.信息级, 【启动】) + 【\\n】)\n",
        "写错流(日志.行(0, 日志.调试级, 【零】) + 【\\n】)\n",
        "写错流(日志.行(951782400, 日志.注意级, 【闰日】) + 【\\n】)\n",
        "日志.信息(【真钟】)\n",
    );
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(out1.is_empty(), "{:?}", String::from_utf8_lossy(&out1));
    let text = String::from_utf8_lossy(&out2).to_string();
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(lines.len(), 5, "{:?}", text); // 四行＋尾 \n 后空段
    assert_eq!(lines[0], "2025-12-11 05:48:20 [信息] 启动", "{:?}", text);
    assert_eq!(lines[1], "1970-01-01 00:00:00 [调试] 零", "{:?}", text);
    assert_eq!(lines[2], "2000-02-29 00:00:00 [注意] 闰日", "{:?}", text);
    assert!(lines[3].ends_with(" [信息] 真钟"), "{:?}", text);
    // 门限：设级(错误级) 后 信息 静默——stderr 只剩一行
    let src = concat!(
        "库 日志 = 【库/日志.tsnow】\n",
        "日志.设级(日志.错误级)\n",
        "日志.信息(【隐】)\n",
        "日志.错误(【显】)\n",
    );
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(out1.is_empty());
    let text = String::from_utf8_lossy(&out2).to_string();
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(lines.len(), 2, "{:?}", text);
    assert!(lines[0].ends_with(" [错误] 显"), "{:?}", text);
}

/// D175：文件系统面原生面——虚拟 FS 内闭环（建→写→改名→读→删→建目录→
/// 删目录→die 族——emu 四 syscall 直操作虚拟 FS）。==树==VM 逐字。
#[test]
fn d175_file_system_native() {
    let src = concat!(
        "建目录(【ds175_dir】)\n",
        "写文件(【ds175_r.txt】, 【内容】)\n",
        "改名(【ds175_r.txt】, 【ds175_n.txt】)\n",
        "文本：读文件(【ds175_n.txt】)\n",
        "删文件(【ds175_n.txt】)\n",
        "尝试 { 读文件(【ds175_n.txt】) } 接住 (e) { 文本：e }\n",
        "删目录(【ds175_dir】)\n",
        "尝试 { 删目录(【ds175_dir】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 删文件(【ds175_不存在】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改名(【ds175_不存】, 【ds175_在】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
    );
    native_matches_vm(src); // src 系 concat! 之 &str——&src 为多余借用
}

/// D177 文件系统面二：列目录/判在——emu 虚拟 FS getdents64(217)/faccessat(269)
/// 闭环 == 树 == VM 逐字。列目录＝码点序数组（内置内排序——emu HashMap 乱序
/// 与真机 readdir 任意序天然同判）；程序自清理（建删对消——曾 ds175 教训）。
#[test]
fn d177_list_exists_native() {
    let src = concat!(
        "建目录(【ds177_dir】)\n",
        "写文件(【ds177_dir/b.txt】, 【1】)\n",
        "写文件(【ds177_dir/阿.txt】, 【2】)\n",
        "写文件(【ds177_dir/a.txt】, 【3】)\n",
        "文本：列目录(【ds177_dir】)\n",
        "文本：判在(【ds177_dir/a.txt】)\n",
        "文本：判在(【ds177_dir/无】)\n",
        "尝试 { 列目录(【ds177_dir/a.txt】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 判在(1) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "删文件(【ds177_dir/b.txt】)\n",
        "删文件(【ds177_dir/阿.txt】)\n",
        "删文件(【ds177_dir/a.txt】)\n",
        "删目录(【ds177_dir】)\n",
    );
    native_matches_vm(src);
}

/// D178 文件系统面三：是目录/是文件——emu 虚拟 FS newfstatat(262)（st_mode@24
/// 按 dirs 集定型）== 树 == VM 逐字。谓词不 die 失败面（ENOENT → 假双问）。
#[test]
fn d178_dir_file_native() {
    let src = concat!(
        "建目录(【ds178_dir】)\n",
        "写文件(【ds178_dir/f.txt】, 【1】)\n",
        "文本：是目录(【ds178_dir】)\n",
        "文本：是文件(【ds178_dir/f.txt】)\n",
        "文本：是目录(【ds178_dir/f.txt】)\n",
        "文本：是文件(【ds178_dir】)\n",
        "文本：是目录(【ds178_无】)\n",
        "文本：是文件(【ds178_无】)\n",
        "尝试 { 是目录(1) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 是文件(真) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "删文件(【ds178_dir/f.txt】)\n",
        "删目录(【ds178_dir】)\n",
    );
    native_matches_vm(src);
}

/// D180 文件系统面四：符号链接与度量——emu VFS links 预置（相对链/断链），
/// 钉 lstat 不跟随（断链仍真）／stat 跟随（链取目标大小、断链 die）／
/// readlink 返回**存储原文**（相对目标保持相对）／判在 断链假 的互补矩阵。
#[test]
fn d180_symlink_size_native() {
    let src = concat!(
        "文本：是链接(【d180/链接】)\n",
        "文本：读链接(【d180/链接】)\n",
        "文本：文件大小(【d180/链接】)\n",
        "文本：是链接(【d180/断链】)\n",
        "文本：判在(【d180/断链】)\n",
        "文本：是链接(【d180/目标.txt】)\n",
        "尝试 { 文件大小(【d180/断链】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 读链接(【d180/目标.txt】) } 接住 (e, 码) { 文本：码 }\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.vfs
        .insert("d180/目标.txt".into(), b"hello".to_vec());
    e.dirs.insert("d180".into());
    e.links.insert("d180/链接".into(), "目标.txt".into());
    e.links.insert("d180/断链".into(), "不存在".into());
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let want = "true\n目标.txt\n5\ntrue\nfalse\nfalse\n取大小失败\n读链接失败\n";
    assert_eq!(String::from_utf8_lossy(&e.out1), want);
}

/// D185：改目录（第 63 对）——E05 题面 emu 闭环（chdir(80) handler＋cwd join
/// 八站点）＋die 族/live 混排程序（caught die 不截断观测——d175 同形）。
/// 进程级 cwd 不能进 in-process 白名单（Q082/083 先例——E05 走 M6 归属形态）。
#[test]
fn d185_chdir_native() {
    // E05 题面：意向环境无关（内容＋布尔）
    let cases = common::extract_cases();
    let c = cases
        .iter()
        .find(|c| c.id == "E05")
        .unwrap_or_else(|| panic!("题集应含 E05"));
    let n = compile_src(&c.program);
    let mut e = Emu::new(&n.img).unwrap();
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let lines: Vec<String> = String::from_utf8_lossy(&e.out1)
        .lines()
        .map(|x| x.to_string())
        .collect();
    let want: Vec<String> = c.expected.lines().map(|x| x.to_string()).collect();
    assert_eq!(lines, want, "E05 emu 输出==意向");

    // die 族＋getcwd 活反映（预期 die 全部 caught——不截断后续观测）
    let src = concat!(
        "建目录(【d185e】)\n",
        "写文件(【d185e/f.txt】, 【X】)\n",
        "文本：当前目录() == 【/】\n",
        "改目录(【d185e】)\n",
        "文本：当前目录() == 【/d185e】\n",
        "改目录(【..】)\n",
        "文本：当前目录() == 【/】\n",
        "尝试 { 改目录(【d185e/f.txt】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改目录(【d185e/无】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改目录(【】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改目录(1) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 改目录() } 接住 (e, 码) { 文本：e 文本：码 }\n",
    );
    let n2 = compile_src(src);
    let mut e2 = Emu::new(&n2.img).unwrap();
    e2.setup_initial_stack();
    e2.run().unwrap();
    assert_eq!(e2.exit, 0, "{}", String::from_utf8_lossy(&e2.out2));
    let want2 = concat!(
        "true\n",
        "true\n",
        "true\n",
        "改目录失败\n改目录失败\n",
        "改目录失败\n改目录失败\n",
        "改目录失败\n改目录失败\n",
        "改目录 的参数需要是文字，得到 数\n参数类型\n",
        "改目录 需要 1 个参数：改目录(路径)\n参数个数\n",
    );
    assert_eq!(String::from_utf8_lossy(&e2.out1), want2);
}

/// D196 运行（第 67 对——进程面）：emu 嵌套执行——子 ELF 供图（vfs），
/// 父经 pipe/fork/dup2/execve/wait4 捕获子 stdout 与出口码；子 die → exit 127
/// 传播；spawn 失败 die「运行失败」（faccessat X_OK 预检——三端同判）；
/// 类型/argc/NUL 面。树/VM 基线＝宿主 spawn tansnow.exe（d196_run_host 同意向）。
#[test]
fn d196_run_native() {
    // 子夹具：文本：【你好，进程】＋1/0 die 形
    let child_ok = compile_src("文本：【你好，进程】");
    let child_die = compile_src("文本：【前】
文本：1 / 0
");
    let src = concat!(
        "尝试 { 运行(【绝不存在_昙雪】, []) } 接住 (e, 码) { 文本：码 }
",
        "名 r = 运行(【子.elf】, [])
",
        "文本：r【0】
",
        "文本：r【1】
",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.vfs.insert("子.elf".into(), child_ok.img);
    e.exe.insert("子.elf".into()); // faccessat X_OK 预检（D193 建模面）
    e.vfs.insert("亡.elf".into(), child_die.img);
    e.exe.insert("亡.elf".into());
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    // 子输出自带尾换行（文本：【你好，进程】→ "你好，进程\n"），父再以
    // 文本：r【1】 打印一次 → 输出尾随一个空行（宿主 d196_run_host 同形）。
    let want = "运行失败
0
你好，进程

";
    assert_eq!(String::from_utf8_lossy(&e.out1), want);
}

/// D184 回审弧：读链接 4096 上限的三端边界哨（D180 立法「固定 4096、截断即
/// die」的原生面已有 ret==bufsiz 歧义防御；VM 曾缺上限——≥4096 字节目标
/// 全量出而原生 die，emu 短目标语料看不见）。恰 4095 过／恰 4096 die——
/// 与原生 ret==bufsiz 歧义防御同判（目标 ≥4096 一律 die，VM 同律）。
#[test]
fn d184_readlink_boundary_native() {
    let src = concat!(
        "文本：长度(读链接(【d180b/满界】))\n",
        "尝试 { 读链接(【d180b/越界】) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "文本：长度(读链接(【d180b/短】))\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.dirs.insert("d180b".into());
    e.links
        .insert("d180b/短".into(), "目标.txt".into());
    e.links
        .insert("d180b/满界".into(), "x".repeat(4095));
    e.links
        .insert("d180b/越界".into(), "y".repeat(4096));
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let want = "4095\n读链接失败\n读链接失败\n6\n";
    assert_eq!(String::from_utf8_lossy(&e.out1), want);
}

/// D193 权限谓词（第 64/65/66 对）：faccessat mode 判定——①环境无关面
/// （新建文件/不存在/目录/NUL/参数类型）native_matches_vm 三端闭环；②
/// ro/exe 集面（chmod 0444/+x 同形——emu 夹具预置，真机面另见 phase4_real
/// d193_permissions_real）。建模：常规文件 0644（R/W 真 X 假）、只读 0444
/// （W 假）、可执行 0755（X 真）、目录 0755 三问皆真（Tcl 同判）。
#[test]
fn d193_permissions_native() {
    // ── 环境无关面：程序自建自清，VM/树/emu 三端同判 ──
    let src = concat!(
        "建目录(【d193目】)\n",
        "写文件(【d193文.txt】, 【x】)\n",
        "文本：可读(【d193文.txt】)\n",
        "文本：可写(【d193文.txt】)\n",
        "文本：可执行(【d193文.txt】)\n",
        "文本：可读(【d193目】)\n",
        "文本：可执行(【d193目】)\n",
        "文本：可读(【d193绝不存在】)\n",
        "文本：可写(【d193绝不存在】)\n",
        "文本：可执行(【d193绝不存在】)\n",
        "尝试 { 可读(连接([【a】, 字符(0)], 【】)) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 可写(1) } 接住 (e, 码) { 文本：e 文本：码 }\n",
        "尝试 { 可执行() } 接住 (e, 码) { 文本：码 }\n",
        "删文件(【d193文.txt】)\n",
        "删目录(【d193目】)\n",
    );
    native_matches_vm(src);

    // ── ro/exe 集面：emu 预置（chmod 同形）——与树端只读属性面同判 ──
    let src2 = concat!(
        "文本：可读(【d193r/只读.txt】)\n",
        "文本：可写(【d193r/只读.txt】)\n",
        "文本：可执行(【d193r/只读.txt】)\n",
        "文本：可读(【d193r/可执行.txt】)\n",
        "文本：可写(【d193r/可执行.txt】)\n",
        "文本：可执行(【d193r/可执行.txt】)\n",
        "文本：可执行(【d193r】)\n",
    );
    let n = compile_src(src2);
    let mut e = Emu::new(&n.img).unwrap();
    e.dirs.insert("d193r".into());
    e.vfs
        .insert("d193r/只读.txt".into(), b"r".to_vec());
    e.ro.insert("d193r/只读.txt".into());
    e.vfs
        .insert("d193r/可执行.txt".into(), b"x".to_vec());
    e.exe.insert("d193r/可执行.txt".into());
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let want2 = "true\nfalse\nfalse\ntrue\ntrue\ntrue\ntrue\n";
    assert_eq!(String::from_utf8_lossy(&e.out1), want2);
}

/// D181 文件系统面五：修改时间——newfstatat 跟随链 st_mtim@88/96 → f64 秒；
/// 模拟器统一锚 1700000000.25（秒 31 位＋0.25 精确可表）。
#[test]
fn d181_mtime_native() {
    let src = concat!(
        "建目录(【d181】)\n",
        "写文件(【d181/文件.txt】, 【x】)\n",
        "名 t = 修改时间(【d181/文件.txt】)\n",
        "文本：类型(t)\n",
        "文本：t == 1700000000.25\n",
        "尝试 { 修改时间(【d181/无】) } 接住 (e, 码) { 文本：码 }\n",
        "文本：修改时间(【d181】) == 1700000000.25\n",
        "删文件(【d181/文件.txt】)\n",
        "删目录(【d181】)\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let want = "数\ntrue\n取修改时间失败\ntrue\n";
    assert_eq!(String::from_utf8_lossy(&e.out1), want);
}


/// D179 程序环境面（章 E）原生围栏：章 E 全题 extract_cases 提取（左栏中文
/// 形态）→ 编译产 ELF → 模拟器执行。模拟器预置 env（昙雪题集=1／昙雪空值=
/// ——与 tiku env_fixtures 同值）＋getcwd(79) 仿真（cwd 恒「/」盘根；内核表
/// 复核 2026-11-11：unistd_64.h #79）。输出==题集意向逐字；E01 拼接得
/// 「//梦e.txt」——vpath 剥前导斜杠（POSIX 多斜杠折叠）同键。
#[test]
fn d179_env_native() {
    let cases = common::extract_cases();
    let env = vec!["昙雪题集=1".to_string(), "昙雪空值=".to_string()];
    for id in ["E01", "E02", "E03", "E04"] {
        let c = cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("题集应含 {}", id));
        let n = compile_src(&c.program);
        let mut e = Emu::new(&n.img).unwrap();
        e.env = env.clone();
        e.setup_initial_stack();
        e.run().unwrap();
        assert_eq!(
            e.exit,
            0,
            "{}：模拟器退出码（out2: {}）",
            id,
            String::from_utf8_lossy(&e.out2)
        );
        assert_eq!(
            e.out1,
            format!("{}\n", c.expected).as_bytes(),
            "{}：模拟器 != 意向",
            id
        );
    }
}

/// D186：缺省式内闭包捕获后参——原生模拟器三端逐字（甲案·词法闭合）。
/// 立即调用形与晚绑定形皆回落定义域；同程序钉 D182 原两案、前参可见、
/// 当前参数自身不可见（回归面）。
#[test]
fn d186_default_capture_native() {
    let src = "名 b = 99\n\
               函数 f(a = 函数() { 结果 b }(), b = 2) { 结果 a }\n\
               文本：f()\n\
               函数 g(a = 函数() { 结果 b }, b = 2) { 结果 a }\n\
               文本：g()()\n\
               函数 f2(a = b, b = 2) { 结果 a }\n\
               文本：f2()\n\
               函数 g2(a = c, c = 2) { 结果 a }\n\
               尝试 { 文本：g2() } 接住 (e) { 文本：e }\n\
               函数 h(a, b = a + 1) { 结果 b }\n\
               文本：h(1)\n\
               函数 前(a = 1, b = 函数() { 结果 a }) { 结果 b() }\n\
               文本：前()\n\
               函数 自(a = 函数() { 结果 a }()) { 结果 a }\n\
               尝试 { 文本：自() } 接住 (e) { 文本：e }";
    let want = "99\n99\n99\n未定义的变量：c\n2\n1\n未定义的变量：a";
    assert_eq!(tree_output(src), want.as_bytes().to_vec(), "树");
    assert_eq!(vm_output(src), want.as_bytes().to_vec(), "VM");
    let n = compile_src(src);
    let (out1, out2, code) = run_emu(&n.img);
    assert_eq!(code, 0);
    assert!(
        out2.is_empty(),
        "原生诊断：{:?}",
        String::from_utf8_lossy(&out2)
    );
    assert_eq!(String::from_utf8_lossy(&out1), format!("{}\n", want), "原生");
}


/// D189：实路径（realpath）——库形态（库/路径）的 emu 三面：链接链／环／缺失＋
/// 「..」在展开后消＋绝对目标＋40 跳边界。纯 昙雪 组合（是链接→读链接→判在），
/// 无新内置、无镜像改动、零换种；真内核语义以 POSIX realpath(3) 为据。
#[test]
fn d189_realpath_native() {
    let src = concat!(
        "库 路径 = 【库/路径.tsnow】\n",
        "文本：路径.实路径(【d189/链接】)\n",
        "文本：路径.实路径(【d189/链接目录】)\n",
        "文本：路径.实路径(【d189/链接目录/../sub/f.txt】)\n",
        "文本：路径.实路径(【d189/../d189/./sub/f.txt】)\n",
        "文本：路径.实路径(【d189/绝对】)\n",
        "文本：判在(【d189/sub】)\n",
        "尝试 { 路径.实路径(【d189/环A】) } 接住 (e) { 文本：查找(e, 【链接过多】) != -1 }\n",
        "尝试 { 路径.实路径(【d189/无】) } 接住 (e) { 文本：查找(e, 【不存在】) != -1 }\n",
        "文本：路径.实路径(【d189/c0】)\n",
        "尝试 { 路径.实路径(【d189/d0】) } 接住 (e) { 文本：查找(e, 【链接过多】) != -1 }\n",
        // D192：ENOTDIR 面（vfs 有文件、dirs 无该目录——与真内核同判）
        "尝试 { 路径.实路径(【d189/sub/f.txt/..】) } 接住 (e) { 文本：查找(e, 【不是目录】) != -1 }\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.vfs.insert("d189/sub/f.txt".into(), b"x".to_vec());
    e.dirs.insert("d189".into());
    e.dirs.insert("d189/sub".into());
    e.links.insert("d189/链接".into(), "sub/f.txt".into());
    e.links.insert("d189/链接目录".into(), "sub".into());
    e.links.insert("d189/绝对".into(), "/d189/sub".into());
    e.links.insert("d189/环A".into(), "环B".into());
    e.links.insert("d189/环B".into(), "环A".into());
    // 40 跳＝恰过（POSIX SYMLOOP_MAX 同量级）；41 跳＝die
    for i in 0..40 {
        let tgt = if i == 39 {
            "sub/f.txt".to_string()
        } else {
            format!("c{}", i + 1)
        };
        e.links.insert(format!("d189/c{}", i), tgt);
    }
    for i in 0..41 {
        let tgt = if i == 40 {
            "sub/f.txt".to_string()
        } else {
            format!("d{}", i + 1)
        };
        e.links.insert(format!("d189/d{}", i), tgt);
    }
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let want = concat!(
        "/d189/sub/f.txt\n",
        "/d189/sub\n",
        "/d189/sub/f.txt\n",
        "/d189/sub/f.txt\n",
        "/d189/sub\n",
        "true\n",
        "true\n",
        "true\n",
        "/d189/sub/f.txt\n",
        "true\n",
        "true\n",
    );
    assert_eq!(String::from_utf8_lossy(&e.out1), want);
}


/// D200 环境写面（第 68/69 对）：设/删三端闭环＋子进程继承＋边界码。
/// 子环境经 execve 的 envp 实参读取（D200 修 emu：曾用 self.env 快照）。
#[test]
fn d200_env_write_native() {
    let child = compile_src("文本：环境变量(【D200CHILD】, 【缺】)");
    let src = concat!(
        "设环境变量(【D200CHILD】, 【子值】)\n",
        "文本：环境变量(【D200CHILD】)\n",
        "设环境变量(【D200EMPTY】, 【】)\n",
        "文本：长度(环境变量(【D200EMPTY】))\n",
        "名 r = 运行(【子.elf】, [])\n",
        "文本：r【1】\n",
        "删环境变量(【D200CHILD】)\n",
        "文本：含(环境列(), 【D200CHILD】)\n",
        "尝试 { 设环境变量(【】, 【x】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 设环境变量(【a=b】, 【x】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 设环境变量(【a】, 连接([【x】, 字符(0)], 【】)) } 接住 (e, 码) { 文本：码 }\n",
        "删环境变量(【D200绝不存在】)\n",
        "文本：【幂等】\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.vfs.insert("子.elf".into(), child.img);
    e.exe.insert("子.elf".into());
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let want = concat!(
        "子值\n",
        "0\n",
        "子值\n",
        "\n",
        "false\n",
        "环境变量无效\n",
        "环境变量无效\n",
        "环境变量无效\n",
        "幂等\n",
    );
    assert_eq!(String::from_utf8_lossy(&e.out1), want);
}

/// D282：删环境变量 全删同名项——继承环境自带重复名（execve 可传）时，
/// 不再「摘下首个翻出后者」（D251 记债清偿；glibc/musl 全删、Go 注释安全面）。
#[test]
fn d282_env_unset_all_native() {
    let src = concat!(
        "删环境变量(【DUP】)\n",
        "文本：含(环境列(), 【DUP】)\n",
        "文本：环境变量(【DUP】, 【缺】)\n",
        "文本：长度(环境列())\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.env = vec![
        "DUP=1".to_string(),
        "DUP=2".to_string(),
        "KEEP=3".to_string(),
    ];
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    assert_eq!(String::from_utf8_lossy(&e.out1), "false\n缺\n1\n");
}

/// D201 运行选项（emu 面）：环境合并（继承＋覆盖——emu execve 读 envp 实参）
/// ＋目录面（open O_DIRECTORY 预检→dirfd 相对 faccessat→子 chdir→execve 程序
/// 原文相对目录解析）＋坏目录/坏对 die 面。宿主 tiku d201_run_options_host
/// 已尽验证面；此处证系统路径（syscall 序）。
#[test]
fn d201_run_options_native() {
    let child = compile_src("文本：环境变量(【D201A】, 【缺】)\n文本：环境变量(【D201B】, 【缺】)\n");
    let child_dir = compile_src("文本：结尾是(当前目录(), 【子目录】)\n");
    let src = concat!(
        "设环境变量(【D201A】, 【旧】)\n",
        "名 r1 = 运行(【子.elf】, [], [[【D201A】, 【新】], [【D201B】, 【加】]])\n",
        "文本：r1【1】\n",
        "文本：环境变量(【D201A】)\n",
        "名 r2 = 运行(【子.elf】, [], 空)\n",
        "文本：r2【1】\n",
        "名 r3 = 运行(【目.elf】, [], 空, 【子目录】)\n",
        "文本：r3【1】\n",
        "尝试 { 运行(【子.elf】, [], 空, 【绝不存在_昙雪目】) } 接住 (e, 码) { 文本：码 }\n",
        "尝试 { 运行(【子.elf】, [], [【x】]) } 接住 (e, 码) { 文本：码 }\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.vfs.insert("子.elf".into(), child.img);
    e.exe.insert("子.elf".into());
    // 目录面夹具：子.elf（另一份）+ 子目录/目.elf——相对程序×目录解析
    e.vfs.insert("子目录/目.elf".into(), child_dir.img);
    e.dirs.insert("子目录".into());
    e.exe.insert("子目录/目.elf".into());
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    let want = concat!(
        // r1：覆盖＋追加（子环境），子输出尾换行＋父打印 → 空行
        "新\n",
        "加\n",
        "\n",
        // 父进程环境零变动
        "旧\n",
        // r2：空环境表＝纯继承
        "旧\n",
        "缺\n",
        "\n",
        // r3：目录面——程序相对子目录解析（dirfd 预检＋chdir），子自证 cwd
        "true\n",
        "\n",
        // die 面
        "参数无效\n",
        "参数类型\n",
    );
    assert_eq!(String::from_utf8_lossy(&e.out1), want);
}
// ==================== D202 自拼热延伸（Y04 墙——原生字符串策略） ====================

/// 辅助：跑 emu，按行取 stdout（保留行数——空行盲区同 vm_lines 注）
fn d202_emu_lines(src: &str) -> Vec<String> {
    let (out, err, code) = run_emu(&compile_src(src).img);
    assert_eq!(code, 0, "退出码：{}", String::from_utf8_lossy(&err));
    String::from_utf8_lossy(&out)
        .lines()
        .map(|x| x.to_string())
        .collect()
}

/// D202：Y04 形 emu 端到端——题集基准表唯一空格的原生解封。
/// 曾 rt_str_cat 全量拷贝＋bump 永生 → 10 万次拼 100 万字「堆耗尽」（D197 审计实测）；
/// 热延伸后总拷贝 O(n)、bump 用量 O(最终长)。
#[test]
fn d202_str_grow_native() {
    let lines = d202_emu_lines(
        "名 s = 【】\n名 块 = 【十十十十十十十十十十】\n名 起 = 时钟()\n循环 i 从 1 到 100000 {\n  s = s + 块\n}\n文本：长度(s)\n文本：时钟() - 起\n",
    );
    assert_eq!(lines[0], "1000000", "Y04 长度意向");
    assert_eq!(lines.len(), 2, "长度行＋耗时行");
}

/// D202 对抗围栏（prove-red——闸若误放行，别名持有者将见变异，D043 试金石原生面）。
#[test]
fn d202_grow_alias_guards_native() {
    // ① 循环前别名：t = s → t 必持旧值（首轮冷启动慢臂产新对象，旧对象永不被变异）
    let o = d202_emu_lines(
        "名 s = 【初】\n名 t = s\n名 块 = 【字】\n循环 i 从 1 到 3 {\n  s = s + 块\n}\n文本：t\n文本：s\n",
    );
    assert_eq!(o, vec!["初", "初字字字"], "循环前别名 t 不见变异");
    // ② 体内别名（双语句）：清洁体闸必须拒绝 grow → 收 各持当轮值
    let o = d202_emu_lines(
        "名 收 = []\n名 s = 【】\n名 块 = 【字】\n循环 i 从 1 到 3 {\n  s = s + 块\n  追加(收, s)\n}\n文本：收\n",
    );
    assert_eq!(o, vec!["[\"字\", \"字字\", \"字字字\"]"], "体内追加——闸拒绝后语义照旧");
    // ③ 当 形条件含调用（调用可把目标串存入他处）→ 闸必须拒绝；逃 内快照逐轮冻结
    let o = d202_emu_lines(
        "名 次 = 0\n名 逃 = []\n名 s = 【a】\n名 块 = 【字】\n函数 存() {\n  次 += 1\n  追加(逃, s)\n  结果 次 < 4\n}\n当 存() {\n  s = s + 块\n}\n文本：逃\n文本：s\n",
    );
    assert_eq!(
        o,
        vec!["[\"a\", \"a字\", \"a字字\", \"a字字字\"]", "a字字字"],
        "当 条件调用面——逃 快照冻结（第 4 次条件假，体不再执行）"
    );
    // ④ 循环重入＋出口后别名：出口 HotReset 必发——否则第二次 f() 首轮快臂变异 收[0]
    let o = d202_emu_lines(
        "名 s = 【a】\n名 收 = []\n名 块 = 【字】\n函数 f() {\n  循环 i 从 1 到 2 {\n    s = s + 块\n  }\n  追加(收, s)\n}\nf()\nf()\n文本：收\n文本：s\n",
    );
    assert_eq!(o, vec!["[\"a字字\", \"a字字字字\"]", "a字字字字"], "重入面——出口失效防收[0] 变异");
    // ⑤ b==x 自拼（memcpy 读写区间 [0,len1)→[len1,2len1) 恒不相交）＋快臂连发
    let o = d202_emu_lines(
        "名 s = 【ab】\n循环 i 从 1 到 2 {\n  s = s + s\n}\n文本：s\n",
    );
    assert_eq!(o, vec!["abababab"], "自拼 s = s + s");
}

/// D204：体级微逃逸闸——Q095 序列化形状（多语句体＋嵌套如果自拼＋调用右参）
/// 原生解封：曾 rt_str_cat 逐次全量拷贝 O(n²)；闸扩面后 O(总长)。
/// 深嵌套数组序列化 2,000 元素 ≈ 8,000 字输出，语义与树端逐字。
#[test]
fn d204_grow_serializer_native() {
    // 序列化形状：递归 + 多语句体 + 嵌套如果自拼（字面右参）+ 调用右参
    let src = "函数 序(x) {\n  名 t = 类型(x)\n  如果 t == 【数】 { 结果 转字(x) }\n  如果 t == 【文字】 { 结果 引(x) }\n  如果 t == 【数组】 {\n    名 r = 【[】\n    名 首 = 真\n    循环 e 于 x {\n      如果 非 首 { r = r + 【, 】 }\n      首 = 假\n      r = r + 序(e)\n    }\n    结果 r + 【]】\n  }\n  结果 【】\n}\n名 深 = []\n循环 i 从 0 到 499 {\n  追加(深, [i, 转字(i), [i, i]])\n}\n文本：长度(序(深))\n";
    let o = d202_emu_lines(src);
    assert_eq!(o.len(), 1, "单行输出：{:?}", o);
    // 500 组元素 × 各自序列化长度的总长（确定性——手算锚：每元素 [i, "i", [i, i]]）
    assert_eq!(o[0], "12560", "序列化总长（确定性锚——500 组 [i,\"i\",[i,i]] 双空格连接）");
}

/// D204：D043 捕获面五形——闸拒绝（慢臂）后语义照旧：别名持有者永不见变异。
/// ①体内裸右值捕获 ②acc 作调实参（追加）③容器字面量捕获 ④下标赋值右值捕获
/// ⑤双累加器（单热环记账）。
#[test]
fn d204_capture_rejects_native() {
    // ①体内裸右值捕获：快照 = s（当轮对象）→ 后续变异不可见（闸拒→慢臂新对象）
    let o = d202_emu_lines(
        "名 s = 【初】\n名 快照 = 【】\n名 块 = 【字】\n循环 i 从 1 到 3 {\n  s = s + 块\n  如果 i == 1 { 快照 = s }\n}\n文本：快照\n文本：s\n",
    );
    assert_eq!(o, vec!["初字", "初字字字"], "体内裸右值捕获——快照持当轮值");
    // ②acc 作调实参（追加(收, s)）→ 闸拒 → 各持当轮值（D202 围栏②的扩面复验）
    let o = d202_emu_lines(
        "名 收 = []\n名 s = 【】\n名 块 = 【字】\n循环 i 从 1 到 3 {\n  s = s + 块\n  追加(收, s)\n}\n文本：收\n",
    );
    assert_eq!(o, vec!["[\"字\", \"字字\", \"字字字\"]"], "追加捕获面");
    // ③容器字面量捕获：名 对 = {【k】: s} → 闸拒（整典打印核对两轮键值）
    let o = d202_emu_lines(
        "名 对表 = []\n名 s = 【】\n名 块 = 【字】\n循环 i 从 1 到 3 {\n  s = s + 块\n  追加(对表, {【k】: s})\n}\n文本：对表【0】\n文本：对表【1】\n",
    );
    assert_eq!(o, vec!["{\"k\": \"字\"}", "{\"k\": \"字字\"}"], "容器字面量捕获面");
    // ④双累加器（单热环记账）→ 闸拒 → 语义照旧
    let o = d202_emu_lines(
        "名 s = 【】\n名 t = 【】\n名 块 = 【字】\n循环 i 从 1 到 3 {\n  s = s + 块\n  t = t + 块\n}\n文本：s\n文本：t\n",
    );
    assert_eq!(o, vec!["字字字", "字字字"], "双累加器面");
    // ⑤循环域旗——多语句体多自拼共享（同 acc 两处自拼都熔 grow——语义面）
    let o = d202_emu_lines(
        "名 s = 【】\n名 块 = 【字】\n循环 i 从 1 到 3 {\n  如果 i > 1 { s = s + 【·】 }\n  s = s + 块\n}\n文本：s\n",
    );
    assert_eq!(o, vec!["字·字·字"], "多语句体双自拼面");
}

/// D205：交错形片段化 emu 端到端——Q095 形 O(总长) 解封（D204 真机边界
/// 「5 万元素堆耗尽」的清偿围栏）。拼接位→追加(隐藏片组, 余式)，循环尾
/// 若 长度>1 { acc = 连接(片, 【】) } 一次成串（bu_jn 一遍量长一次分配一遍拷贝）。
#[test]
fn d205_fragment_serializer_native() {
    // 2 万元素数组序列化——确定性锚：Σ十进制位 88894＋分隔 2×19999＋两端括号 2＝128894
    let src = "函数 序(x) {\n  名 t = 类型(x)\n  如果 t == 【数】 { 结果 转字(x) }\n  如果 t == 【文字】 { 结果 引(x) }\n  如果 t == 【数组】 {\n    名 r = 【[】\n    名 首 = 真\n    循环 e 于 x {\n      如果 非 首 { r = r + 【, 】 }\n      首 = 假\n      r = r + 序(e)\n    }\n    结果 r + 【]】\n  }\n  结果 【】\n}\n名 大组 = []\n循环 i 从 1 到 20000 {\n  追加(大组, i)\n}\n名 出 = 序(大组)\n文本：长度(出)\n文本：段(出, 0, 7)\n文本：段(出, 长度(出) - 4, 长度(出) - 1)\n";
    let o = d202_emu_lines(src);
    assert_eq!(o, vec!["128894", "[1, 2, 3", "000]"], "2 万元素 O(总长) 序列化（D204 前堆耗尽尺度量级）");
    // 典臂混形：顶层自拼＋链式左叶——两拼接位同改写
    let src2 = "函数 序典(x) {\n  名 t = 类型(x)\n  如果 t == 【数】 { 结果 转字(x) }\n  名 r = 【\\{】\n  名 首 = 真\n  循环 k 于 x {\n    如果 非 首 { r = r + 【, 】 }\n    首 = 假\n    r = r + 引(k) + 【: 】 + 序典(x[k])\n  }\n  结果 r + 【\\}】\n}\n文本：序典({【甲】: 1, 【乙】: {【丙】: 2}})\n";
    let o2 = d202_emu_lines(src2);
    assert_eq!(o2, vec!["{\"甲\": 1, \"乙\": {\"丙\": 2}}"], "典臂混形（链式左叶同片段化）");
}

/// D205：判据负形五面——片段化不适用时语义逐字节保真（回落 grow/慢臂/普通路）。
/// ①零迭代数初值（长度守恒——r 保持 0）②零迭代文字初值（无追加跳过赋值）
/// ③中途读 acc（他现即拒——值随拼随更新）④读 长度(acc)（同拒面）
/// ⑤数累加器（判据⑤静态文字槽拒——算术和语义）。
#[test]
fn d205_reject_faces_native() {
    let o = d202_emu_lines(
        "名 r = 0\n当 假 {\n  r = r + 转字(1)\n}\n文本：r\n",
    );
    assert_eq!(o, vec!["0"], "零迭代数初值——长度守恒");
    let o = d202_emu_lines(
        "名 s = 【原】\n循环 i 从 5 到 3 {\n  s = s + 转字(i)\n}\n文本：s\n",
    );
    assert_eq!(o, vec!["原"], "零迭代文字初值——无追加跳过赋值");
    let o = d202_emu_lines(
        "名 t = 【中】\n循环 i 从 1 到 3 {\n  t = t + 转字(i)\n  文本：t\n}\n",
    );
    assert_eq!(o, vec!["中1", "中12", "中123"], "中途读 acc——增量值保真");
    let o = d202_emu_lines(
        "名 u = 【慢】\n循环 i 从 1 到 3 {\n  u = u + 转字(i)\n  文本：长度(u)\n}\n",
    );
    assert_eq!(o, vec!["2", "3", "4"], "读 长度(acc)——增量长度保真");
    let o = d202_emu_lines(
        "名 n = 0\n名 字组 = 【甲乙】\n循环 c 于 字组 {\n  n = n + 长度(转字(c))\n}\n文本：n\n",
    );
    assert_eq!(o, vec!["2"], "数累加器——算术和语义（静态文字槽拒）");
}

/// D205：别名面＋跳出面＋链式独占副路＋内置遮蔽拒面。
/// 循环前别名 t = s：片段化零原地变异——别名持入口值（D043 同判）。
#[test]
fn d205_alias_break_chain_native() {
    let o = d202_emu_lines(
        "名 s = 【a】\n名 t = s\n循环 i 从 1 到 2 {\n  s = s + 转字(i)\n}\n文本：t\n文本：s\n",
    );
    assert_eq!(o, vec!["a", "a12"], "循环前别名——别名持入口值，acc 连接后新串");
    let o = d202_emu_lines(
        "名 u = 【断】\n循环 i 从 1 到 5 {\n  u = u + 转字(i)\n  如果 i == 2 { 跳出 }\n}\n文本：u\n",
    );
    assert_eq!(o, vec!["断12"], "跳出——部分值落地");
    let o = d202_emu_lines(
        "名 v = 【链】\n循环 i 从 1 到 2 {\n  v = v + 转字(i) + 【·】\n}\n文本：v\n",
    );
    assert_eq!(o, vec!["链1·2·"], "链式独占形（无顶层自拼——副路收集）");
    let o = d202_emu_lines(
        "函数 f() {\n  名 追加 = 5\n  名 r = 【a】\n  循环 i 从 1 到 2 {\n    r = r + 转字(i)\n  }\n  结果 r + 转字(追加)\n}\n文本：f()\n",
    );
    assert_eq!(o, vec!["a125"], "内置名被局部遮蔽——片段化保守拒（用户 追加 不被劫持）");
}

/// D206 回审：D205 判据两负形修复面（emu 端到端——与 regressions 同语料）。
#[test]
fn d206_decl_and_upval_rejects_native() {
    let o = d202_emu_lines(
        "函数 f() {
  名 r = 【外】
  循环 i 从 1 到 2 {
    名 r = r + 转字(i)
    r = r + 【·】
  }
  结果 r
}
文本：f()
",
    );
    assert_eq!(o, vec!["外"], "定-acc 混合形——外层 r 不被收尾写坏");
    let o = d202_emu_lines(
        "函数 外层() {
  名 追加 = 5
  函数 内层() {
    名 r = 【a】
    循环 i 从 1 到 2 {
      r = r + 转字(i)
    }
    结果 r + 转字(追加)
  }
  结果 内层()
}
文本：外层()
",
    );
    assert_eq!(o, vec!["a125"], "上值链遮蔽——用户 追加 不被合成调用劫持");
}

/// D214：spawn 参数校验序三端同文——坏环境＋坏程序时先验环境表（纯输入）
/// 再做路径预检（OS 操作），与宿主 spawn_args 同序（取证：MSVC _spawnle「验证
/// 其参数…不生成任何新进程」／Python Popen 先验 args 类型／Node spawn 前边界
/// 检查）。曾原生 bu_run/bu_exit 先 faccessat 预检→「运行失败/出口失败」与宿主
/// 「环境表项名/值需要是文字」分裂（D176 三端同文）。
#[test]
fn d214_spawn_validate_order_native() {
    for (src, want) in [
        ("尝试 { 出口(【绝不存在x】, [], [[1, 2]]) } 接住 (e) { 文本：e }", "出口 的环境表项名需要是文字，得到 数"),
        ("尝试 { 运行(【绝不存在x】, [], [[1, 2]]) } 接住 (e) { 文本：e }", "运行 的环境表项名需要是文字，得到 数"),
        ("尝试 { 出口(【绝不存在x】, [], [[【k】, 2]]) } 接住 (e) { 文本：e }", "出口 的环境表项值需要是文字，得到 数"),
        ("尝试 { 运行(【绝不存在x】, [], [[【k】, 2]]) } 接住 (e) { 文本：e }", "运行 的环境表项值需要是文字，得到 数"),
    ] {
        let n = compile_src(src);
        let (out1, _out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "应接住：{}", src);
        assert_eq!(String::from_utf8_lossy(&out1).trim(), want, "原生校验序：{}", src);
    }
}

/// D215：拒绝采样消模偏置原生面——保序列黄金对拍（Python 原型独立计算，D051；
/// 与 tiku d215_random_rejection_golden 树/VM 同源）。bu_rd 帧槽 −8 range/
/// −16 bias/−24 limit，x≥limit 重抽；bias==0（2 的幂）不拒绝。
#[test]
fn d215_random_rejection_native() {
    for (src, want) in [
        ("设种子(42)\n循环 i 从 1 到 8 { 文本：随机(0, 2) }", "2\n2\n2\n1\n2\n2\n2\n0"),
        ("设种子(100)\n循环 i 从 1 到 8 { 文本：随机(1, 6) }", "4\n5\n2\n5\n4\n5\n2\n1"),
        ("设种子(7)\n循环 i 从 1 到 8 { 文本：随机(0, 9) }", "0\n5\n2\n3\n4\n1\n4\n1"),
        ("设种子(42)\n循环 i 从 1 到 5 { 文本：随机(1, 6) }", "6\n3\n6\n5\n6"),
    ] {
        let n = compile_src(src);
        let (out1, _out2, code) = run_emu(&n.img);
        assert_eq!(code, 0, "退出码：{}", src);
        assert_eq!(String::from_utf8_lossy(&out1).trim(), want, "原生拒绝采样：{}", src);
    }
}
/// D223：模块形 fuzz 的原生抽样（gen_module_pair 共享生成器——三端随机网）。
/// 120 案：写沙盒两文件 → `fuzz_native_cmp_path`（lex_in 物化导入）→ 树/VM
/// 基线＋emu 对拍（含 die trace 组块）。种子域 60,300,000 起。
#[test]
fn d223_fuzz_modules_native() {
    let dir = std::path::Path::new("build/vm-sandbox/d223n");
    std::fs::create_dir_all(dir).unwrap();
    for i in 0..120u64 {
        let seed = 60_300_000 + i;
        let (lib, main) = fuzz_gen::gen_module_pair(
            &mut fuzz_gen::Rng(seed),
            &fuzz_gen::POOLS_A,
            &format!("模{}.tsnow", seed),
        );
        let libp = dir.join(format!("模{}.tsnow", seed));
        let mainp = dir.join(format!("主{}.tsnow", seed));
        std::fs::write(&libp, &lib).unwrap();
        std::fs::write(&mainp, &main).unwrap();
        let r = std::panic::catch_unwind(|| {
            fuzz_native_cmp_path(&main, Some(mainp.to_str().unwrap()));
        });
        let _ = std::fs::remove_file(&libp);
        let _ = std::fs::remove_file(&mainp);
        if r.is_err() {
            panic!(
                "seed {} 模块形原生分歧\n── 模块 ──\n{}── 主 ──\n{}",
                seed, lib, main
            );
        }
    }
}

// ==================== D227 清洁体闸扩面——只读内置白名单（原生面） ====================

/// D227：只读内置白名单三面。
/// ①堆尺开启证明——体含读位调用（长度(s)，i==0 执行一次——闸面判定只看存在；
///   自拼臂逐轮零他分配）3 万次自拼：若闸未开（D204 行为）慢臂累计分配 ≈ 2n² ≈
///   1.8GB ＞ 1.5GiB 堆顶必「堆耗尽」die 127〔D227 时点实测——D252 提帽 2.5GiB
///   后同型证明需 ＞2.5GiB；本面不依赖 die 故不变〕；快臂 O(最终长) ≈ 120KB 完跑＝
///   白名单开启的机器裁决（结构性 prove-red——改表行即死）。
/// ②恒等返回对抗——环境变量 缺省位 原样返回：闸必须拒，否则快臂回拨使 皿 全
///   别名见最终值——逐轮冻结面即机器裁决。
/// ③环内读位拷贝——段 派生值入容器：闸开而段分配使快臂惰性——语义逐字照旧。
#[test]
fn d227_readonly_whitelist_native() {
    let o = d202_emu_lines(
        "名 s = 【头】
名 块 = 【十十十十】
循环 i 从 0 到 29999 {
  如果 i == 0 {
    名 量 = 长度(s)
  }
  s = s + 块
}
文本：长度(s)
",
    );
    assert_eq!(o.len(), 1, "单行：{:?}", o);
    assert_eq!(o[0], "120001", "3 万次体读位自拼——快臂完跑（1＋30000×4）");
    let o = d202_emu_lines(
        "名 s = 【初】
名 皿 = []
循环 i 从 1 到 3 {
  s = s + 【字】
  追加(皿, 环境变量(【D227X_绝不存在】, s))
}
文本：皿
文本：s
",
    );
    assert_eq!(
        o,
        vec!["[\"初字\", \"初字字\", \"初字字字\"]", "初字字字"],
        "缺省位恒等返回——闸拒后逐轮冻结"
    );
    let o = d202_emu_lines(
        "名 s = 【头】
名 皿 = []
循环 i 从 1 到 3 {
  s = s + 【字】
  追加(皿, 段(s, 0, 0))
}
文本：皿
文本：s
",
    );
    assert_eq!(o, vec!["[\"头\", \"头\", \"头\"]", "头字字字"], "读位拷贝面——语义照旧（段 区间含两端 D015）");
}

/// D339：原生 repr 转义——容器元素与字典键走同一转义核；嵌套换行不再撑行。
#[test]
fn d339_repr_escapes_native() {
    native_matches_vm("文本：[【a\"b】]");
    native_matches_vm("文本：{【k\"1】: 【v\\nw】}");
    native_matches_vm("文本：[[【x\\\\y】]]");
    native_matches_vm("文本：转字([【a\"b】])");
    native_matches_vm("文本：[引(【a\"b】)]");
}


/// 之二十：x86 原生 BigInt 零乘法 SIGSEGV 根治（`rt_mag_mul` 零分支尾跳 `rt_big_norm`
/// 约定入参 rdi 却曾误写 lea rax，遗留垃圾指针解引用；A64 无此病）。大数相减得 BigInt 零
/// （不经 Small 归一路径）再自乘，Emu 级断言输出 0 且退出 0（零 WSL 依赖）。
#[test]
fn d_bigint_zero_mul_native() {
    let src = concat!(
        "名 a = 100000000000000000000\n",
        "名 b = a - a\n",
        "文本：b * b\n",
        "文本：a * b + 7\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    assert_eq!(String::from_utf8_lossy(&e.out1), "0\n7\n", "BigInt 零乘法输出");
}


/// 之二十一：`运行` 第 5 参 输入（文字）——x86 Emu 级围栏（零 WSL 依赖）：
/// ① тив文字喂子进程 stdin（memfd_create→write→lseek→dup2(fd,0)→子 exec 读）：
///    子读行＋余量输出「甲/乙」；② 空 输入保持旧 stdin 透传（本 emu 空 stdin →
///    子读行 EOF die 127 回码）——5 参新面与 D196 旧语义同测。
#[test]
fn d_run_stdin_native_emu() {
    let child = compile_src("名 a = 读行()\n名 b = 标准输入()\n文本：a + 【/】 + 去空白(b)\n");
    let src = concat!(
        "名 r = 运行(【子.elf】, [], 空, 【子目录】, 【甲\\n乙\\n】)\n",
        "文本：r【0】\n",
        "文本：去空白(r【1】)\n",
        "名 r2 = 运行(【子.elf】, [], 空, 【子目录】, 空)\n",
        "文本：r2【0】\n",
    );
    let n = compile_src(src);
    let mut e = Emu::new(&n.img).unwrap();
    e.vfs.insert("子目录/子.elf".into(), child.img);
    e.dirs.insert("子目录".into());
    e.exe.insert("子目录/子.elf".into());
    e.setup_initial_stack();
    e.run().unwrap();
    assert_eq!(e.exit, 0, "{}", String::from_utf8_lossy(&e.out2));
    assert_eq!(
        String::from_utf8_lossy(&e.out1),
        "0\n甲/乙\n127\n",
        "运行 第 5 参喂料与空透传两面"
    );
}
