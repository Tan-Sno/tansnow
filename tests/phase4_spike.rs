//! 阶段 4 预研尖刺（M0）：纯 Rust 零依赖构造 Linux 静态 ELF64 可执行映像。
//!
//! 证明三件事（D051 机器裁决）：
//! 1. ELF64 头 + 程序头 + 代码 + 数据的逐字节构造可行（结构断言全过）；
//! 2. 手写 x86-64 机器码（write/exit 直接 syscall，nanoc 路线）字节正确
//!    ——由 binutils objdump 独立反汇编裁决（本机 MSYS2 提供）；
//! 3. 「昙雪」的原生第一声：输出【你好，昙雪！】（UTF-8 十九字节）。
//!
//! 执行验证（诚实记录；D385 复核改写）：ELF 能被 objdump 解码 ≠ 内核能加载——
//! 实跑裁决在 `phase4_real`（本机 WSL 发行版 `tansnow`；缺席即跳过）。

use std::process::Command;

const BASE: u64 = 0x400_000; // 传统静态可_exec加载基址
const CODE_OFF: u64 = 64 + 56; // ehdr(64) + 1×phdr(56) 之后即代码
const MSG: &[u8] = "你好，昙雪！\n".as_bytes(); // 6 个三字节汉字 + 换行 = 19 字节

/// 小端写入器——ELF 是纯小端格式
struct Le(Vec<u8>);
impl Le {
    fn new() -> Self {
        Le(Vec::new())
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
}

/// 构造完整静态 ELF64 映像。代码段（手写机器码）：
/// ```text
/// mov edi, 1        ; fd = stdout        BF 01 00 00 00
/// mov esi, msg地址  ; 缓冲区             BE 9A 00 40 00
/// mov edx, 19       ; 长度               BA 13 00 00 00
/// mov eax, 1        ; sys_write          B8 01 00 00 00
/// syscall           ;                    0F 05
/// mov edi, 0        ; 退出码              BF 00 00 00 00
/// mov eax, 60       ; sys_exit           B8 3C 00 00 00
/// syscall           ;                    0F 05
/// ```
fn build_hello_elf() -> Vec<u8> {
    let msg_vaddr = BASE + CODE_OFF + 34; // 代码 34 字节之后是消息
    let mut e = Le::new();

    // ---- e_ident：魔数/64位/小端/版本1/SysV ----
    e.bytes(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0x00]);
    e.bytes(&[0u8; 8]); // ABI 版本 + 填充
                        // ---- Elf64_Ehdr 其余 48 字节 ----
    e.u16(2); // e_type = ET_EXEC（静态，无 INTERP）
    e.u16(62); // e_machine = EM_X86_64
    e.u32(1); // e_version
    e.u64(BASE + CODE_OFF); // e_entry = 0x400078
    e.u64(64); // e_phoff：紧随头
    e.u64(0); // e_shoff：无节头表（运行不需）
    e.u32(0); // e_flags
    e.u16(64); // e_ehsize
    e.u16(56); // e_phentsize
    e.u16(1); // e_phnum：单 PT_LOAD
    e.u16(64); // e_shentsize（惯例值，虽无节）
    e.u16(0); // e_shnum
    e.u16(0); // e_shstrndx

    // ---- Elf64_Phdr：单段 R+X，整文件映射到 0x400000 ----
    e.u32(1); // p_type = PT_LOAD
    e.u32(5); // p_flags = PF_R | PF_X
    e.u64(0); // p_offset
    e.u64(BASE); // p_vaddr
    e.u64(BASE); // p_paddr
                 // p_filesz/p_memsz 依赖总长，先占位后回填（先占位再原位回填——阶段3 教训 4 的纪律）
    let sz_at = e.0.len();
    e.u64(0);
    e.u64(0);
    e.u64(0x1000); // p_align

    // ---- 代码（34 字节手写机器码）----
    let code: [u8; 34] = [
        0xBF,
        0x01,
        0x00,
        0x00,
        0x00, // mov edi,1
        0xBE,
        (msg_vaddr & 0xFF) as u8,
        ((msg_vaddr >> 8) & 0xFF) as u8,
        ((msg_vaddr >> 16) & 0xFF) as u8,
        ((msg_vaddr >> 24) & 0xFF) as u8, // mov esi,msg
        0xBA,
        0x13,
        0x00,
        0x00,
        0x00, // mov edx,19
        0xB8,
        0x01,
        0x00,
        0x00,
        0x00, // mov eax,1 (sys_write)
        0x0F,
        0x05, // syscall
        0xBF,
        0x00,
        0x00,
        0x00,
        0x00, // mov edi,0
        0xB8,
        0x3C,
        0x00,
        0x00,
        0x00, // mov eax,60 (sys_exit)
        0x0F,
        0x05, // syscall
    ];
    assert_eq!(e.0.len(), CODE_OFF as usize, "代码必须紧跟程序头");
    e.bytes(&code);
    e.bytes(MSG);

    let total = e.0.len() as u64;
    e.0[sz_at..sz_at + 8].copy_from_slice(&total.to_le_bytes()); // p_filesz
    e.0[sz_at + 8..sz_at + 16].copy_from_slice(&total.to_le_bytes()); // p_memsz
    e.0
}

#[test]
fn elf_structure() {
    let b = build_hello_elf();
    // 头部逐字段
    assert_eq!(&b[0..4], b"\x7fELF", "魔数");
    assert_eq!(b[4], 2, "ELFCLASS64");
    assert_eq!(b[5], 1, "小端");
    assert_eq!(b[6], 1, "EV_CURRENT");
    assert_eq!(le16(&b, 0x10), 2, "ET_EXEC 静态");
    assert_eq!(le16(&b, 0x12), 62, "EM_X86_64");
    assert_eq!(le64(&b, 0x18), BASE + CODE_OFF, "入口=代码起点");
    assert_eq!(le64(&b, 0x20), 64, "phoff");
    assert_eq!(le16(&b, 0x34), 64, "ehsize");
    assert_eq!(le16(&b, 0x36), 56, "phentsize");
    assert_eq!(le16(&b, 0x38), 1, "单 phdr");
    // 程序头逐字段
    assert_eq!(le32(&b, 0x40), 1, "PT_LOAD");
    assert_eq!(le32(&b, 0x44), 5, "R|X");
    assert_eq!(le64(&b, 0x48), 0, "offset=0 整文件");
    assert_eq!(le64(&b, 0x50), BASE, "vaddr");
    assert_eq!(le64(&b, 0x60), b.len() as u64, "filesz=全长");
    assert_eq!(le64(&b, 0x68), b.len() as u64, "memsz=全长");
    // 代码与消息落位（代码内偏移：mov eax,1 在 15，首 syscall 在 20，次 syscall 在 32）
    assert_eq!(le32(&b, CODE_OFF as usize + 16), 1, "mov eax,1 → sys_write");
    assert_eq!(
        &b[CODE_OFF as usize + 20..CODE_OFF as usize + 22],
        &[0x0F, 0x05],
        "syscall #1"
    );
    assert_eq!(
        &b[CODE_OFF as usize + 32..CODE_OFF as usize + 34],
        &[0x0F, 0x05],
        "syscall #2"
    );
    assert_eq!(&b[b.len() - MSG.len()..], MSG, "消息收尾（代码后紧跟）");
    assert_eq!(b.len(), 173, "总长 = 头64+phdr56+码34+消息19");
}

/// binutils objdump 独立裁决：反汇编我们的字节，序列与寄存器必须逐条吻合。
/// 极简 ELF 无节头表（内核加载不需要），故用 binary 模式直接反汇编代码字节。
/// 工具缺席时让过（结构断言已过），但本机（MSYS2）应当裁决到位。
#[test]
fn objdump_adjudicates_encoding() {
    let b = build_hello_elf();
    let out_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("build")
        .join("spike");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("hello.elf"), &b).unwrap();
    std::fs::write(
        out_dir.join("hello_code.bin"),
        &b[CODE_OFF as usize..CODE_OFF as usize + 34],
    )
    .unwrap();

    // D182：objdump 缺席＝**硬失败**（对齐 `phase4_native::disasm_code` 的
    // `.expect("本机应有 objdump（MSYS2）")`）——曾静默 `return` 让过，是全仓
    // 最后一处「缺席即过」：换机/CI 上反汇编裁决会无声消失而测试仍报 ok。
    let out = Command::new("objdump")
        .arg("-D")
        .arg("-b")
        .arg("binary")
        .arg("-m")
        .arg("i386:x86-64")
        .arg("--adjust-vma=0x400078")
        .arg(out_dir.join("hello_code.bin"))
        .output()
        .expect("本机应有 objdump（MSYS2）——反汇编裁决不可缺席即过");
    assert!(
        out.status.success(),
        "objdump 应能反汇编：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);

    // 抽出指令行：「  400078:\tbf 01 00 00 00 \tmov    $0x1,%edi」
    let insns: Vec<&str> = text
        .lines()
        .filter(|l| l.contains('\t') && l.split('\t').nth(1).is_some_and(|c| c.contains(' ')))
        .map(|l| l.split('\t').next_back().unwrap().trim())
        .collect();
    let want = [
        "mov    $0x1,%edi",
        "mov    $0x40009a,%esi",
        "mov    $0x13,%edx",
        "mov    $0x1,%eax",
        "syscall",
        "mov    $0x0,%edi",
        "mov    $0x3c,%eax",
        "syscall",
    ];
    assert_eq!(insns.len(), want.len(), "指令数：{:?}", insns);
    for (got, w) in insns.iter().zip(&want) {
        assert_eq!(got, w, "objdump 反汇编必须逐条吻合");
    }
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
