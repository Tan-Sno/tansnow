//! x86-64 编码器——唯一产码出口（M1 白名单制）。
//!
//! 只编码本后端实际发出的指令形；每加一种形，tests/phase4_native.rs 的
//! 迷你模拟器与 objdump 黄金必须同步认得（新增未裁决的形 = 破坏纪律）。
//!
//! 寻址只允许：寄存器、[基址]、[基址+disp8]、[基址+disp32]；SIB 仅 rsp/r12
//! 基址的无变址形（M4a 实装——index=100 scale=0），RIP 相对全禁——绝对地址先
//! mov reg, imm64 装入寄存器再间接访问，编码期断言拦截。
//! 字节操作数仅限低四位寄存器（al/cl/dl/bl），不涉 REX 扩展位歧义。

/// 寄存器编号（0..15，按 x86 编码序）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(non_camel_case_types)]
pub enum R {
    rax = 0,
    rcx,
    rdx,
    rbx,
    rsp,
    rbp,
    rsi,
    rdi,
    r8,
    r9,
    r10,
    r11,
    r12,
    r13,
    r14,
    r15,
}

/// XMM 寄存器（仅 0..4——白名单禁 REX.R/B 扩展歧义）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(non_camel_case_types)]
pub enum X {
    x0 = 0,
    x1,
    x2,
    x3,
    x4,
}

/// 条件码（jcc 编号）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cc {
    O = 0x0,
    Eq = 0x4,
    Ne = 0x5,
    Lt = 0xC,
    Ge = 0xD,
    Le = 0xE,
    Gt = 0xF,
    B = 0x2,
    Ae = 0x3,
    Be = 0x6,
    A = 0x7,
    S = 0x8,
    Par = 0xA,
}

/// 内存操作数：[基址 + 位移]
#[derive(Clone, Copy, Debug)]
pub struct Mem {
    pub base: R,
    pub disp: i32,
}

impl Mem {
    pub fn base(b: R) -> Self {
        Mem { base: b, disp: 0 }
    }
    pub fn disp(b: R, d: i32) -> Self {
        Mem { base: b, disp: d }
    }
}

/// 操作数：寄存器或内存
#[derive(Clone, Copy, Debug)]
pub enum OpRm {
    Reg(R),
    Mem(Mem),
}

impl From<R> for OpRm {
    fn from(r: R) -> Self {
        OpRm::Reg(r)
    }
}

/// 算术逻辑操作（组扩展号用于 imm 形）
#[derive(Clone, Copy, Debug)]
pub enum AluOp {
    Add,
    Adc,
    Or,
    And,
    Sub,
    Xor,
    Cmp,
}

impl AluOp {
    fn op_rm_r(self) -> u8 {
        match self {
            AluOp::Add => 0x01,
            AluOp::Adc => 0x11,
            AluOp::Or => 0x09,
            AluOp::And => 0x21,
            AluOp::Sub => 0x29,
            AluOp::Xor => 0x31,
            AluOp::Cmp => 0x39,
        }
    }
    fn op_r_rm(self) -> u8 {
        match self {
            AluOp::Add => 0x03,
            AluOp::Adc => 0x13,
            AluOp::Or => 0x0B,
            AluOp::And => 0x23,
            AluOp::Sub => 0x2B,
            AluOp::Xor => 0x33,
            AluOp::Cmp => 0x3B,
        }
    }
    fn ext(self) -> u8 {
        match self {
            AluOp::Add => 0,
            AluOp::Adc => 2,
            AluOp::Or => 1,
            AluOp::And => 4,
            AluOp::Sub => 5,
            AluOp::Xor => 6,
            AluOp::Cmp => 7,
        }
    }
}

/// 机器码累加器
#[derive(Default)]
pub struct Enc {
    pub b: Vec<u8>,
}

impl Enc {
    pub fn new() -> Self {
        Enc { b: Vec::new() }
    }
    pub fn byte(&mut self, v: u8) {
        self.b.push(v);
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.b.extend_from_slice(v);
    }
    pub fn len(&self) -> u32 {
        self.b.len() as u32
    }
    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }

    // ---- 核心：单操作数指令形（rm 位）----

    /// 发射 [REX][0F?][opcode] modrm [sib] disp —— reg 字段 + rm 操作数
    fn emit_rm(&mut self, w: bool, is_f: bool, opcode: u8, reg_field: u8, rm_op: OpRm) {
        // SIB：仅 rsp/r12 基址（index=100 无变址、scale=0）——objdump 裁决其位形
        let (mod_bits, rm_low, b_bit, disp, sib) = match rm_op {
            OpRm::Reg(r) => (0b11u8, (r as u8) & 7, (r as u8) >> 3, None, None),
            OpRm::Mem(m) => {
                let low = (m.base as u8) & 7;
                let b = (m.base as u8) >> 3;
                let sib = if low == 4 { Some(0b00_100_100u8) } else { None };
                if m.disp == 0 && low != 5 {
                    (0b00u8, low, b, None, sib)
                } else if m.disp == 0 && low == 5 {
                    // rbp/r13 零位移：mod=01 + disp8=0（mod=00 即 RIP 相对，禁）——与汇编器同形
                    (0b01u8, low, b, Some(Disp::D8(0)), sib)
                } else if (-128..=127).contains(&m.disp) {
                    (0b01u8, low, b, Some(Disp::D8(m.disp as u8)), sib)
                } else {
                    (0b10u8, low, b, Some(Disp::D32(m.disp)), sib)
                }
            }
        };
        let r_bit = reg_field >> 3;
        let need_rex = w || r_bit != 0 || b_bit != 0;
        if need_rex {
            self.byte(0x40 | ((w as u8) << 3) | (r_bit << 2) | b_bit);
        }
        if is_f {
            self.byte(0x0F);
        }
        self.byte(opcode);
        self.byte((mod_bits << 6) | ((reg_field & 7) << 3) | rm_low);
        if let Some(s) = sib {
            self.byte(s);
        }
        if let Some(d) = disp {
            match d {
                Disp::D8(v) => self.byte(v),
                Disp::D32(v) => self.bytes(&v.to_le_bytes()),
            }
        }
    }

    // ---- mov 族 ----

    /// mov r64, imm64（B8+rd + REX.W）
    pub fn mov_r_imm64(&mut self, dst: R, v: u64) {
        self.byte(0x48 | ((dst as u8) >> 3)); // REX.W 恒需（64 位立即数形）
        self.byte(0xB8 + ((dst as u8) & 7));
        self.bytes(&v.to_le_bytes());
    }

    /// mov r64, imm32 符号扩展（C7 /0）
    pub fn mov_r_imm32(&mut self, dst: R, v: i32) {
        self.emit_rm(true, false, 0xC7, 0, OpRm::Reg(dst));
        self.bytes(&v.to_le_bytes());
    }

    /// mov r/m64, r64（89 /r）
    pub fn mov_rm_r(&mut self, dst: impl Into<OpRm>, src: R) {
        self.emit_rm(true, false, 0x89, src as u8, dst.into());
    }

    /// mov r64, r/m64（8B /r）
    pub fn mov_r_rm(&mut self, dst: R, src: impl Into<OpRm>) {
        self.emit_rm(true, false, 0x8B, dst as u8, src.into());
    }

    /// mov r/m8, r8（88 /r）——仅低四位寄存器
    pub fn mov_rm8_r8(&mut self, dst: impl Into<OpRm>, src: R) {
        assert!((src as u8) < 4, "字节形仅限 al/cl/dl/bl");
        self.emit_rm(false, false, 0x88, src as u8, dst.into());
    }

    /// mov r8, r/m8（8A /r）——仅低四位寄存器
    pub fn mov_r8_rm8(&mut self, dst: R, src: impl Into<OpRm>) {
        assert!((dst as u8) < 4, "字节形仅限 al/cl/dl/bl");
        self.emit_rm(false, false, 0x8A, dst as u8, src.into());
    }

    /// mov r64, r/m64（8B /r）——寄存器间形别名
    pub fn mov_r(&mut self, dst: R, src: impl Into<OpRm>) {
        self.emit_rm(true, false, 0x8B, dst as u8, src.into());
    }

    /// lea r64, m（8D /r）
    pub fn lea_r_m(&mut self, dst: R, src: Mem) {
        self.emit_rm(true, false, 0x8D, dst as u8, OpRm::Mem(src));
    }

    // ---- 算术/逻辑 ----

    /// op r/m64, r64
    pub fn alu_rm_r(&mut self, op: AluOp, dst: impl Into<OpRm>, src: R) {
        self.emit_rm(true, false, op.op_rm_r(), src as u8, dst.into());
    }

    /// op r64, r/m64
    pub fn alu_r_rm(&mut self, op: AluOp, dst: R, src: impl Into<OpRm>) {
        self.emit_rm(true, false, op.op_r_rm(), dst as u8, src.into());
    }

    /// op r/m64, imm8（83 /x ib）
    pub fn alu_rm_imm8(&mut self, op: AluOp, dst: impl Into<OpRm>, v: i8) {
        self.emit_rm(true, false, 0x83, op.ext(), dst.into());
        self.byte(v as u8);
    }

    /// op r/m64, imm32（81 /x id）
    pub fn alu_rm_imm32(&mut self, op: AluOp, dst: impl Into<OpRm>, v: i32) {
        self.emit_rm(true, false, 0x81, op.ext(), dst.into());
        self.bytes(&v.to_le_bytes());
    }

    /// test r/m64, r64（85 /r）
    pub fn test_rm_r(&mut self, dst: impl Into<OpRm>, src: R) {
        self.emit_rm(true, false, 0x85, src as u8, dst.into());
    }

    /// test r/m64, imm32（F7 /0）
    pub fn test_rm_imm32(&mut self, dst: impl Into<OpRm>, v: i32) {
        self.emit_rm(true, false, 0xF7, 0, dst.into());
        self.bytes(&v.to_le_bytes());
    }

    /// neg r/m64（F7 /3）
    pub fn neg_rm(&mut self, dst: impl Into<OpRm>) {
        self.emit_rm(true, false, 0xF7, 3, dst.into());
    }

    /// mul r/m64：rdx:rax ← rax × rm（F7 /4，无符号）
    pub fn mul_rm(&mut self, src: impl Into<OpRm>) {
        self.emit_rm(true, false, 0xF7, 4, src.into());
    }

    /// div r/m64：rax ← 商，rdx ← 余（F7 /6，无符号）
    pub fn div_rm(&mut self, src: impl Into<OpRm>) {
        self.emit_rm(true, false, 0xF7, 6, src.into());
    }

    /// idiv r/m64：rax ← 商，rdx ← 余（F7 /7，带符号；除零/MIN÷−1 由调用方先护）
    pub fn idiv_rm(&mut self, src: impl Into<OpRm>) {
        self.emit_rm(true, false, 0xF7, 7, src.into());
    }

    /// cqo：rdx:rax ← rax 符号扩展（48 99）
    pub fn cqo(&mut self) {
        self.byte(0x48);
        self.byte(0x99);
    }

    /// imul r64, r/m64（0F AF /r，取低 64 位）
    pub fn imul_r_rm(&mut self, dst: R, src: impl Into<OpRm>) {
        self.emit_rm(true, true, 0xAF, dst as u8, src.into());
    }

    // ---- SSE 标量双精度（M2：xmm0–4 寄存器形，无内存形）----

    /// addsd xmm, xmm（F2 0F 58）
    pub fn addsd(&mut self, dst: X, src: X) {
        self.sse2(0x58, dst, src);
    }
    /// subsd xmm, xmm（F2 0F 5C）
    pub fn subsd(&mut self, dst: X, src: X) {
        self.sse2(0x5C, dst, src);
    }
    /// mulsd xmm, xmm（F2 0F 59）
    pub fn mulsd(&mut self, dst: X, src: X) {
        self.sse2(0x59, dst, src);
    }
    /// divsd xmm, xmm（F2 0F 5E）
    pub fn divsd(&mut self, dst: X, src: X) {
        self.sse2(0x5E, dst, src);
    }
    /// ucomisd xmm, xmm（66 0F 2E）——标志反映 dst 与 src 的大小关系
    pub fn ucomisd(&mut self, dst: X, src: X) {
        self.byte(0x66);
        self.byte(0x0F);
        self.byte(0x2E);
        self.byte(0xC0 | ((dst as u8) << 3) | (src as u8));
    }
    fn sse2(&mut self, opcode: u8, dst: X, src: X) {
        self.byte(0xF2);
        self.byte(0x0F);
        self.byte(opcode);
        self.byte(0xC0 | ((dst as u8) << 3) | (src as u8));
    }

    /// movq xmm, r64（66 48+rb 0F 6E）
    pub fn movq_x_r(&mut self, dst: X, src: R) {
        self.byte(0x66);
        self.byte(0x48 | ((src as u8) >> 3));
        self.byte(0x0F);
        self.byte(0x6E);
        self.byte(0xC0 | ((dst as u8) << 3) | ((src as u8) & 7));
    }

    /// movq r64, xmm（66 48+rb 0F 7E /r）——xmm 走 REG 域、r64 走 RM 域
    /// （REX.B 扩 r64 高位。曾与模拟器成对反接：编码写反 + 模拟器读反，
    ///  互相印证掩盖——objdump 独立裁决出 movq %xmm10 幽灵形后击毙）
    pub fn movq_r_x(&mut self, dst: R, src: X) {
        self.byte(0x66);
        self.byte(0x48 | ((dst as u8) >> 3));
        self.byte(0x0F);
        self.byte(0x7E);
        self.byte(0xC0 | ((src as u8) << 3) | ((dst as u8) & 7));
    }

    /// cvtsi2sd xmm, r64（F2 48+rb 0F 2A）：i64 → f64 就近舍入
    pub fn cvtsi2sd(&mut self, dst: X, src: R) {
        self.byte(0xF2);
        self.byte(0x48 | ((src as u8) >> 3));
        self.byte(0x0F);
        self.byte(0x2A);
        self.byte(0xC0 | ((dst as u8) << 3) | ((src as u8) & 7));
    }

    /// cvttsd2si r64, xmm（F2 48+rr 0F 2C）：f64 → i64 向零截断；域外/NaN → 0x8000…（整数不定值）
    pub fn cvttsd2si(&mut self, dst: R, src: X) {
        self.byte(0xF2);
        self.byte(0x48 | (((dst as u8) >> 3) << 2));
        self.byte(0x0F);
        self.byte(0x2C);
        self.byte(0xC0 | (((dst as u8) & 7) << 3) | (src as u8));
    }

    // ---- 移位 ----

    /// shl r/m64, cl（D3 /4）
    pub fn shl_rm_cl(&mut self, dst: impl Into<OpRm>) {
        self.emit_rm(true, false, 0xD3, 4, dst.into());
    }

    /// shr r/m64, cl（D3 /5）
    pub fn shr_rm_cl(&mut self, dst: impl Into<OpRm>) {
        self.emit_rm(true, false, 0xD3, 5, dst.into());
    }

    /// sar r/m64, cl（D3 /7）——算术右移（右移 内置：与 i64>>/BigInt floor 语义一致）
    pub fn sar_rm_cl(&mut self, dst: impl Into<OpRm>) {
        self.emit_rm(true, false, 0xD3, 7, dst.into());
    }

    /// shl r/m64, imm8（C1 /4，imm ∈ 1..64）
    pub fn shl_rm_imm8(&mut self, dst: impl Into<OpRm>, v: u8) {
        self.emit_rm(true, false, 0xC1, 4, dst.into());
        self.byte(v);
    }

    /// shr r/m64, imm8（C1 /5）
    pub fn shr_rm_imm8(&mut self, dst: impl Into<OpRm>, v: u8) {
        self.emit_rm(true, false, 0xC1, 5, dst.into());
        self.byte(v);
    }

    /// shld r/m64, r64, cl（0F A5 /r）
    pub fn shld_rm_r_cl(&mut self, dst: impl Into<OpRm>, hi: R) {
        self.emit_rm(true, true, 0xA5, hi as u8, dst.into());
    }

    /// shrd r/m64, r64, cl（REX.W 0F AD /r）——64 位跨字右移（M5b divmod 余数回除）
    pub fn shrd_rm_r_cl(&mut self, dst: impl Into<OpRm>, lo: R) {
        self.emit_rm(true, true, 0xAD, lo as u8, dst.into());
    }

    /// 前导零计数（D290：BSR（0F BD /r）＋`xor 63`——源非零保证（norm 顶肢），
    /// lzcnt＝63−bsr。免 LZCNT 的 F3 前缀在无 BMI1/ABM 的 x86-64 上按 BSR 解码
    /// ——语义不同且源零未定义，属静默错值面；该形兼容全部 x86-64）
    pub fn lzcnt_r_rm(&mut self, dst: R, src: impl Into<OpRm>) {
        self.emit_rm(true, true, 0xBD, dst as u8, src.into()); // 0F BD（无 F3）
        self.emit_rm(true, false, 0x83, 6, dst.into());
        self.byte(63);
    }

    // ---- 32 位 mov（u32 limb 存取——8B 编码无 REX.W；r8-15 由 REX.B/R 承载）----
    /// mov r32, r/m32（8B，清高 32 位）
    pub fn mov_r32_rm32(&mut self, dst: R, src: impl Into<OpRm>) {
        self.emit_rm(false, false, 0x8B, dst as u8, src.into());
    }
    /// mov r/m32, r32（8B）
    pub fn mov_rm32_r32(&mut self, dst: impl Into<OpRm>, src: R) {
        self.emit_rm(false, false, 0x89, src as u8, dst.into());
    }
    /// mov r32, imm32（B8+r，清高 32 位）
    pub fn mov_r32_imm32(&mut self, dst: R, v: i32) {
        let b = (dst as u8) & 7;
        if (dst as u8) >= 8 {
            self.byte(0x41);
        }
        self.byte(0xB8 + b);
        self.bytes(&v.to_le_bytes());
    }

    // ---- 控制流 ----

    /// jmp rel32（E9）——返回占位偏移
    pub fn jmp_rel32(&mut self) -> u32 {
        let at = self.len();
        self.byte(0xE9);
        self.bytes(&0i32.to_le_bytes());
        at
    }

    /// jcc rel32（0F 8x）——返回占位偏移
    pub fn jcc_rel32(&mut self, cc: Cc) -> u32 {
        let at = self.len();
        self.byte(0x0F);
        self.byte(0x80 | cc as u8);
        self.bytes(&0i32.to_le_bytes());
        at
    }

    /// call rel32（E8）——返回占位偏移
    pub fn call_rel32(&mut self) -> u32 {
        let at = self.len();
        self.byte(0xE8);
        self.bytes(&0i32.to_le_bytes());
        at
    }

    /// call r/m64（FF /2）——间接调用（M3：rt_call → 语言函数入口）
    pub fn call_rm(&mut self, target: OpRm) {
        self.emit_rm(false, false, 0xFF, 2, target);
    }

    /// 原位回填 rel32（先占位后回填——阶段 3 教训 4 的纪律）
    pub fn patch_rel32(&mut self, at: u32, target: u32) {
        let next = at + 5;
        let rel = target as i64 - next as i64;
        let rel = i32::try_from(rel).expect("rel32 跳距溢出");
        self.b[at as usize + 1..at as usize + 5].copy_from_slice(&rel.to_le_bytes());
    }

    /// 回填 mov r,imm64 的绝对地址（imm64 位于 at..at+8——M4c 标签取址）
    pub fn patch_abs64(&mut self, at: u32, v: u64) {
        self.b[at as usize..at as usize + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// ret（C3）
    pub fn ret(&mut self) {
        self.byte(0xC3);
    }

    /// push r64（50+rd / 41 50+rd）
    pub fn push_r(&mut self, r: R) {
        if (r as u8) >= 8 {
            self.byte(0x41);
        }
        self.byte(0x50 + ((r as u8) & 7));
    }

    /// pop r64（58+rd / 41 58+rd）
    pub fn pop_r(&mut self, r: R) {
        if (r as u8) >= 8 {
            self.byte(0x41);
        }
        self.byte(0x58 + ((r as u8) & 7));
    }

    /// syscall（0F 05）
    pub fn syscall(&mut self) {
        self.bytes(&[0x0F, 0x05]);
    }
}

enum Disp {
    D8(u8),
    D32(i32),
}
