//! 手写 x86-64 机器码运行时（M1–M2）——全部经 encode.rs 产码，objdump 裁决。
//!
//! 函数一览（调用约定：rdi/rsi/rdx 传参、rax 返回、其余全易失；r12–r15 被调保存）：
//!
//! **帧/寄存器纪律两级约定（D116 成文；违者即 D108 rcx／D113 实参偏移／D116 neg 旗
//! 一族的静默错值）**：
//! 1. 语言函数（cgen 产码）ABI＝被调方仅保 rbp/rsp（S6 前置债 A 收窄）；调用方现场
//!    由 rt_call 自存（rbp＋r12–r15＋[rbp-40/48/56] 三帧槽——见 emit_call 头注）。
//! 2. 运行时内部 helper 互调**无全易失默认**：caller 跨 call 持有 rbx/r12–r15 活值时，
//!    被调 helper 必须入口显式 push 保全（rt_call/rt_builtin/rt_sort_cmp/rt_big_*/
//!    rt_fixed_*/rt_big_to_str 全族现状如此）；caller 持 caller-saved（rax–r11）活值
//!    跨 call 一律**禁止**——值先落帧槽（rt_builtin 的 sub rsp,96 区，[rbp-8..-128]，
//!    臂内自选不撞点）再调、返回后重装。新 helper 入族前先对表：本文件的 push 序列
//!    与调用方的活寄存器清单必须成对出现，消费侧围栏钉行为（d116_keep_neg_native）。
//!
//! - _start      ：初始化 bump 指针 → call main → exit(0)
//! - rt_write    ：write(fd, buf, len) 写环——EINTR 重试、短写续写、失败 exit(127)
//! - rt_die      ：write(2, msg)+换行 → exit(127)——一切显式诊断的出口
//! - rt_exit0    ：exit(0)
//! - rt_print_val：Val* 分派打印 + 换行（tag: 1=int 2=flt 3=str 4=bool）
//! - rt_print_int：i64 → 十进制 → write（包装 rt_int_to_buf）
//! - rt_int_to_buf：i64 → 十进制写入 [rsi] → rax=len（无符号幅值路径，MIN 亦正确）
//! - rt_str_new  ：bump 分配 StrObj{rc=1,len} → 返回 bytes 指针
//! - rt_memcpy   ：字节循环拷贝
//! - rt_print_flt：浮点最短往返打印 → write（包装 rt_flt_to_buf）
//! - rt_flt_to_buf：浮点最短往返 → 写入 [rsi] → rax=len（fltspec.rs 的逐步机器码转录）
//! - rt_val_to_str：Val* → StrObj*（repr 两段：rt_repr_len 定长 → rt_repr_app 落字节；
//!   顶层/嵌套两形——嵌套文字带半角引号，D034 打印形逐字符对齐）
//! - rt_streq    ：两 StrObj 内容相等 → 1/0
//! - rt_str_cat  ：两 StrObj 拼接 → 新 StrObj（+ 的文字分支）
//! - rt_str_grow ：D202 自拼热延伸——FuseBin 同槽形加速通道（快臂回拨重分配只拷 b 段；
//!   慢臂 rt_str_cat；两臂注册热环 {HotPtr,HotEnd}——别名安全由编译面清洁体闸保证）
//!
//! M4a 容器族（对象布局见下方常量区；调用约定同上）：
//! - rt_arr_new/push/pop：数组三件（头指针永驻——别名 D043 互见；增长 cap×2 换块）
//! - rt_dict_new/set：字典（键必 STR；已有键原位换值保插入序；D385 起 FNV 哈希索引
//!   ＋rt_streq 复核——曾逐条线性扫描）
//! - rt_index_get/set：下标族（负尾索引=len+i；越界/缺键动态拼装诊断）
//! - rt_iter_new/next：快照迭代（数组元素浅拷/字符串逐码点造单字/字典键快照）
//! - rt_cp_count/step：UTF-8 码点计数/步进（「中英双语」=4——chars().count 语义）
//! - rt_builtin：四内置分派（长度/追加/弹出/段；其余 ID → die M4b）
//! - rt_deep_eq：容器深相等（别名指针即等；字典与序无关；深度护栏 MSG_DEEPCYCLE）
//! - rt_die_typ/ix/dkey/seg：「得到 X」类型拼装与三处动态文案拼装 → rt_die
//!
//! 值表示（16B）：tag@+0（0=未定义哨兵，.bss 零初始化即得）1=Small(i64)@+8
//! 2=Float(f64 位形)@+8 3=Str(StrObj*)@+8 4=Bool(0/1)@+8。
//! StrObj：rc@+0 len@+8 bytes@+16。字面量 StrObj 的 rc = u64::MAX（静态永生；
//! M1/M2 无 decref——台账）。
//!
//! u384 辅助（乘/除/比/移）全部展开为 6 字常量偏移序列——零变址寻址，
//! 与 fltspec.rs 孪生体逐步同构；tests/phase4_native.rs 模拟执行差分裁决。

use super::encode::*;
use crate::errcode;

/// 数据符号（mod.rs 布局后回填绝对地址）
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DataSym {    Nl,  // "\n"
    P5,  // 5^k 表（143×48B）
    P10, // 10^q 表（116×48B）
    HeapStart,
    HeapEnd,
    Bump,                 // bump 指针（.bss 单元）
    Globals,              // 全局表（.bss）
    Static(&'static str), // 诊断/特殊串（原样字节，不带头）
    Lit(usize),           // 程序字面量（StrObj 形态，cgen 的 lits 表）
    Raw(usize),           // 原样字节串（cgen 的 raws 表：缺省参数诊断/函数名等运行期串）
    NullVal,              // 16B 静态 空 Val（cell 初始化源）
    Depth,                // 语言帧深计数（.bss；VM frames.len() 的原生同构）
    CurInfo,              // 当前帧 ProtoInfo*（.bss；递归过深诊断取顶层名）
    TrySp,                // 尝试栈游标（字节偏移，0=空——M4c）
    ErrPtr,               // pending_err 指针（.bss——ErrLoad 源）
    ErrLen,               // pending_err 长度（.bss）
    ErrCode,              // 待接错误码描述符指针（.bss——D107；进 catch 前由发射点装）
    HotPtr,               // D202 自拼热环：上次热延伸/热注册产物 StrObj*（.bss 零初值）
    HotEnd,               // D202 自拼热环：该产物分配末尾＝注册时的 Bump（.bss 零初值）
    StackLimit,           // D291 栈字节护栏界（序言验界）；D385 起＝rt_stk_init 写自管栈界
    DepthMax,             // D385 帧数档位（rt_call 验界；缺省 2000，TANSNOW_DEPTH 可抬）
    TryBuf,               // 尝试记录栈 TRY_CAP×40B（.bss）
    Argc,                 // 进程参数个数（_start 捕获——M4d 参数表）
    Argv,                 // 参数指针表（_start 捕获）
    Envp,                 // 环境指针表（_start 捕获——D179：argv NULL 后的指针链，
                          // System V ABI 初始栈；环境变量/环境列 零 syscall 同源）
    Seed,                 // LCG 种子（M4d——builtins.rs 同常数同序）
    CurLine,              // 当前源码行（D064：每条 Ins::Line 写入，die_hard 拼诊断尾）
    ProtoInfo(usize),     // 函数元信息（rodata；Closure/rt_call 共用）
    /// D212：走链元数据（rodata 16B：{rc_dispatch_ret, nprotos}——精确站点
    /// 分类：die 帧的返回址恰落 rt_call 派发 call 之后一址＝昙雪帧；余皆
    /// helper die（walk 首 proto 命中跳记）；nprotos＝proto 线性扫上界）
    TraceMeta,
    /// D212：语句锚表字节块（rodata；(u32 ip_offset, u32 行) 有序对——
    /// ProtoInfo.ANCH_PTR 指向；idx 与 ProtoInfo 同序）
    Blob(usize),
    CodeDesc(usize),      // 错误码描述符 {bytes*, len}（rodata D107 表——发射器装码源）
}

/// D307 产码账本：非重定位的符号化立即数站点。
/// `at` 为 `Em.e.b` 内的立即数起点，`width` 为 4（imm32）；布局后由账本视图清零，
/// 比对时只比符号（RawLen/LitLen/StaticLen），不比具体长度。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RefKind {
    RawLen(usize),           // cgen.raws[idx] 的长度（变量名/函数名/重定义诊断等）
    LitLen(usize),           // cgen.lits[idx] 的长度
    StaticLen(&'static str), // 静态诊断文案的长度
}

/// **可译性（D308/D310）**：判据单一事实源在 [`crate::native::Translatable`]——
/// 此处只实现，不另立判据。
///
/// 账本归一只许掩「**可译**」差异——即标识符名（`RawLen`）：
/// 题集第 11 条规定双语两形态「字符串字面量序列必须逐项相同」，静态诊断
/// 文案两形态共用同一 runtime 常量，故 `LitLen`/`StaticLen` 的长度在两形态
/// 下**必然相同**。把它们一并清零＝无谓放宽口径（掩掉本该擒的分裂），
/// 与「测试恒真比缺陷更危险」同源。
///
/// 实测锚：收窄至只清 `RawLen` 后 117 题白名单仍全绿（D308 探针）。
impl crate::native::Translatable for RefKind {
    fn translatable(&self) -> bool {
        matches!(self, RefKind::RawLen(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RefSite {
    pub at: u32,
    pub width: u8,
    pub kind: RefKind,
}

pub const TAG_INT: u64 = 1;
pub const TAG_FLT: u64 = 2;
pub const TAG_STR: u64 = 3;
pub const TAG_BOOL: u64 = 4;
pub const TAG_NULL: u64 = 5;
pub const TAG_FN: u64 = 6;
pub const TAG_ARR: u64 = 7;
pub const TAG_DICT: u64 = 8;
pub const TAG_BUILTIN: u64 = 9;
// （TAG_ITER=10 已退役：M4a 迭代器走帧内槽形态未用此 tag——M9b-3 自洽清理删除，
//  防与 TAG_BIG 撞号误导）
pub const RC_STATIC: u64 = u64::MAX;

// ---- M4a 容器对象布局（《docs/阶段4实施计划.md》§六之五语义契约第 1 条） ----
// ArrObj：rc@0 len@8 cap@16 elems*@24——元素独立块：增长换块不换头（别名 D043 互见）
pub const ARR_LEN: i32 = 8;
pub const ARR_CAP: i32 = 16;
pub const ARR_ELEMS: i32 = 24;
// DictObj：rc@0 len@8 cap@16 entries*@24；entry＝key StrObj*@0＋Val(16B)＝24B 插入序
pub const DICT_LEN: i32 = 8;
pub const DICT_CAP: i32 = 16;
pub const DICT_ENTRIES: i32 = 24;
pub const ENT_KEY: i32 = 0;
pub const ENT_TAG: i32 = 8;
pub const ENT_PAY: i32 = 16;
pub const ENT_SIZE: i32 = 24;
// IterObj：rc@0 len@8 pos@16 elems*@24——快照迭代（VM IterNew 复制语义同构）
pub const ITER_LEN: i32 = 8;
pub const ITER_POS: i32 = 16;
pub const ITER_ELEMS: i32 = 24;

// ---- 内置 ID（bytecode 已存 canonical 规范名；rt_builtin 分发键） ----
pub const BUILTIN_LEN: u64 = 1; // 长度
pub const BUILTIN_PUSH: u64 = 2; // 追加
pub const BUILTIN_POP: u64 = 3; // 弹出
pub const BUILTIN_SEG: u64 = 4; // 段
pub const BUILTIN_HAS: u64 = 5; // 含
pub const BUILTIN_ISEMPTY: u64 = 6; // 是空
pub const BUILTIN_TOSTR: u64 = 7; // 转字
pub const BUILTIN_QUOTE: u64 = 8; // 引
pub const BUILTIN_TYPEOF: u64 = 9; // 类型
pub const BUILTIN_VAL: u64 = 10; // 数值
pub const BUILTIN_LINES: u64 = 11; // 拆行
pub const BUILTIN_LIST: u64 = 12; // 列
pub const BUILTIN_CLOCK: u64 = 13; // 时钟
pub const BUILTIN_WRITEF: u64 = 14; // 写文件
pub const BUILTIN_READF: u64 = 15; // 读文件
pub const BUILTIN_ARGS: u64 = 16; // 参数表
pub const BUILTIN_READL: u64 = 17; // 读行
pub const BUILTIN_SEED: u64 = 18; // 设种子
pub const BUILTIN_RANDOM: u64 = 19; // 随机
pub const BUILTIN_FIND: u64 = 20; // 查找（M9b）
pub const BUILTIN_SPLIT: u64 = 21; // 切分
pub const BUILTIN_REPLACE: u64 = 22; // 替换
pub const BUILTIN_TRIM: u64 = 23; // 去空白
pub const BUILTIN_UPPER: u64 = 24; // 大写
pub const BUILTIN_LOWER: u64 = 25; // 小写
pub const BUILTIN_STARTSW: u64 = 26; // 开头是
pub const BUILTIN_ENDSW: u64 = 27; // 结尾是
pub const BUILTIN_TONUM: u64 = 28; // 文转数（M9b-2 整数＋M9b-3 浮点正确舍入）
                                   // S5-1 前置债三件（阶段 5 A 形态硬前置：位打包/重定位/产 ELF）
pub const BUILTIN_AND: u64 = 29; // 位与
pub const BUILTIN_IOR: u64 = 30; // 位或
pub const BUILTIN_XOR: u64 = 31; // 位异或
pub const BUILTIN_NOT: u64 = 32; // 位反
pub const BUILTIN_SHL: u64 = 33; // 左移
pub const BUILTIN_SHR: u64 = 34; // 右移
pub const BUILTIN_WRITEB: u64 = 35; // 写字节
pub const BUILTIN_READB: u64 = 36; // 读字节
pub const BUILTIN_CHAR: u64 = 37; // 字符
pub const BUILTIN_STDIN: u64 = 38; // 标准输入（D065 流终律——没有名字的读文件）
pub const BUILTIN_JOIN: u64 = 39; // 连接（D066 接合律——拆行/切分 的逆运算）
pub const BUILTIN_WARN: u64 = 40; // 警告（D068 警告通道——stderr 非致命输出）
pub const BUILTIN_ORD: u64 = 41; // 转码（D072——字符 的逆，S5-2b NFC 地基）
pub const BUILTIN_SORT: u64 = 42; // 排序（D108——稳定插入排序，D048 预留条款兑现）
pub const BUILTIN_KEEP: u64 = 43; // 保留（D109——定点半偶，甲案）
pub const BUILTIN_ROUND: u64 = 44; // 取整（D109——roundTiesToEven）
pub const BUILTIN_ASSERT: u64 = 45; // 断言（D130——恒激活；失败 die 码「断言失败」）
pub const BUILTIN_ASSERT_EQ: u64 = 46; // 断言等（D130——ops::eq 同源；失败并印双值）
pub const BUILTIN_WSE: u64 = 47; // 写错流（D170——stderr 裸写，写文件 家族）
pub const BUILTIN_UNLINK: u64 = 48; // 删文件（D175——文件系统面一）
pub const BUILTIN_MKDIR: u64 = 49; // 建目录（D175）
pub const BUILTIN_RMDIR: u64 = 50; // 删目录（D175——仅空目录）
pub const BUILTIN_RENAME: u64 = 51; // 改名（D175——POSIX 原子替换）
pub const BUILTIN_READDIR: u64 = 52; // 列目录（D177——getdents64，码点序）
pub const BUILTIN_EXISTS: u64 = 53; // 判在（D177——faccessat F_OK 跟随链）
pub const BUILTIN_ISDIR: u64 = 54; // 是目录（D178——newfstatat st_mode S_IFDIR）
pub const BUILTIN_ISFILE: u64 = 55; // 是文件（D178——newfstatat st_mode S_IFREG）
pub const BUILTIN_GETCWD: u64 = 56; // 当前目录（D179——getcwd(79)＋缓冲自扫 NUL）
pub const BUILTIN_GETENV: u64 = 57; // 环境变量（D179——envp 链前缀匹配「名=」）
pub const BUILTIN_ENVLIST: u64 = 58; // 环境列（D179——envp 快照典，插入序=环境序）
pub const BUILTIN_ISLINK: u64 = 59; // 是链接（D180——newfstatat AT_SYMLINK_NOFOLLOW 判 S_IFLNK）
pub const BUILTIN_READLINK: u64 = 60; // 读链接（D180——readlink(89) 固定 4096 缓冲，截断即 die）
pub const BUILTIN_FILESIZE: u64 = 61; // 文件大小（D180——newfstatat flags=0 跟随链，st_size@48）
pub const BUILTIN_MTIME: u64 = 62; // 修改时间（D181——newfstatat flags=0，st_mtim@88/96→f64 秒）
pub const BUILTIN_CHDIR: u64 = 63; // 改目录（D185——chdir(80)，内核表 syscall_64.tbl 复核 2026-11-12）
pub const BUILTIN_READABLE: u64 = 64; // 可读（D193——faccessat R_OK 跟随链）
pub const BUILTIN_WRITABLE: u64 = 65; // 可写（D193——faccessat W_OK 跟随链）
pub const BUILTIN_EXECUTABLE: u64 = 66; // 可执行（D193——faccessat X_OK 跟随链）
pub const BUILTIN_RUN: u64 = 67; // 运行（D196——pipe＋fork＋execve＋wait4 单管道捕获）
pub const BUILTIN_EXEC: u64 = 70; // 出口（D213——execve 直连替换——成功无返回）
pub const BUILTIN_SETENV: u64 = 68; // 设环境变量（D200——进程级写面，链上覆盖/追加）
pub const BUILTIN_UNSETENV: u64 = 69; // 删环境变量（D200——链上摘除，缺失幂等）
/// canonical 名 → 内置 ID（M4a 四件＋M4b 九件＋M9b 八件；IO/随机六件归 M4d）
pub fn builtin_id(name: &str) -> Option<u64> {
    Some(match name {
        "长度" => BUILTIN_LEN,
        "追加" => BUILTIN_PUSH,
        "弹出" => BUILTIN_POP,
        "段" => BUILTIN_SEG,
        "含" => BUILTIN_HAS,
        "是空" => BUILTIN_ISEMPTY,
        "转字" => BUILTIN_TOSTR,
        "引" => BUILTIN_QUOTE,
        "类型" => BUILTIN_TYPEOF,
        "数值" => BUILTIN_VAL,
        "拆行" => BUILTIN_LINES,
        "列" => BUILTIN_LIST,
        "时钟" => BUILTIN_CLOCK,
        "写文件" => BUILTIN_WRITEF,
        "读文件" => BUILTIN_READF,
        "参数表" => BUILTIN_ARGS,
        "读行" => BUILTIN_READL,
        "标准输入" => BUILTIN_STDIN,
        "设种子" => BUILTIN_SEED,
        "随机" => BUILTIN_RANDOM,
        "查找" => BUILTIN_FIND,
        "切分" => BUILTIN_SPLIT,
        "连接" => BUILTIN_JOIN,
        "警告" => BUILTIN_WARN,
        "转码" => BUILTIN_ORD,
        "排序" => BUILTIN_SORT,
        "保留" => BUILTIN_KEEP,
        "取整" => BUILTIN_ROUND,
        "断言" => BUILTIN_ASSERT,
        "断言等" => BUILTIN_ASSERT_EQ,
        "写错流" => BUILTIN_WSE,
        "删文件" => BUILTIN_UNLINK,
        "建目录" => BUILTIN_MKDIR,
        "删目录" => BUILTIN_RMDIR,
        "改名" => BUILTIN_RENAME,
        "列目录" => BUILTIN_READDIR,
        "判在" => BUILTIN_EXISTS,
        "是目录" => BUILTIN_ISDIR,
        "是文件" => BUILTIN_ISFILE,
        "当前目录" => BUILTIN_GETCWD,
        "环境变量" => BUILTIN_GETENV,
        "环境列" => BUILTIN_ENVLIST,
        "是链接" => BUILTIN_ISLINK,
        "读链接" => BUILTIN_READLINK,
        "文件大小" => BUILTIN_FILESIZE,
        "修改时间" => BUILTIN_MTIME,
        "改目录" => BUILTIN_CHDIR,
        "可读" => BUILTIN_READABLE,
        "可写" => BUILTIN_WRITABLE,
        "可执行" => BUILTIN_EXECUTABLE,
        "运行" => BUILTIN_RUN,
        "设环境变量" => BUILTIN_SETENV,
        "删环境变量" => BUILTIN_UNSETENV,
        "出口" => BUILTIN_EXEC,
        "替换" => BUILTIN_REPLACE,
        "去空白" => BUILTIN_TRIM,
        "大写" => BUILTIN_UPPER,
        "小写" => BUILTIN_LOWER,
        "开头是" => BUILTIN_STARTSW,
        "结尾是" => BUILTIN_ENDSW,
        "文转数" => BUILTIN_TONUM,
        "位与" => BUILTIN_AND,
        "位或" => BUILTIN_IOR,
        "位异或" => BUILTIN_XOR,
        "位反" => BUILTIN_NOT,
        "左移" => BUILTIN_SHL,
        "右移" => BUILTIN_SHR,
        "写字节" => BUILTIN_WRITEB,
        "读字节" => BUILTIN_READB,
        "字符" => BUILTIN_CHAR,
        _ => return None,
    })
}

// M4a 诊断（VM 文案逐字对齐，含「原生运行时：」前缀惯例；「得到 X」族 = 前缀 + 类型名拼装）
pub const MSG_ITER_NUM: &str = "原生运行时：于 只能遍历文字/数组/字典，得到 数";
pub const MSG_ITER_BOOL: &str = "原生运行时：于 只能遍历文字/数组/字典，得到 真假值";
pub const MSG_ITER_NULL: &str = "原生运行时：于 只能遍历文字/数组/字典，得到 空";
pub const MSG_ITER_FN: &str = "原生运行时：于 只能遍历文字/数组/字典，得到 函数";
// 「得到 X」族前缀（vm.rs:418/744-746 逐字 + 类型名经 rt_die_typ 拼装）
pub const MSG_DKEY_GET: &str = "原生运行时：字典的键需要是文字，得到 ";
pub const MSG_IXGET_INT: &str = "原生运行时：数组下标需要整数，得到 ";
pub const MSG_IXGET_ONLY: &str = "原生运行时：只有数组/字典能下标，得到 ";
// 下标赋值族（vm.rs:768-770 逐字——无类型名）
pub const MSG_IXSET_INT: &str = "原生运行时：数组下标需要整数";
pub const MSG_IXSET_KEY: &str = "原生运行时：字典的键需要文字";
pub const MSG_IXSET_ONLY: &str = "原生运行时：只有数组/字典能下标赋值";
// D037 全文（ops.rs eq 的首臂——空 参与判等即诊断，空==空 亦死）
pub const MSG_NULLEQ: &str = "原生运行时：空 不能参与比较——空 是「无结果」的记号，不是值；想判断有没有结果，请让函数交出真假（结果 真 / 结果 假）";
// D130 断言/断言等（文案与 builtins.rs 逐字同源——原生运行时： 前缀差异为既定诊断面）
pub const MSG_AS_ARGC_LO: &str =
    "原生运行时：断言 需要 1 或 2 个参数：断言(条件) 或 断言(条件, 消息)";
pub const MSG_AS_ARGC_HI: &str = "原生运行时：断言 最多 2 个参数：断言(条件) 或 断言(条件, 消息)";
pub const MSG_AS_COND: &str = "原生运行时：断言 的条件必须是真假值，得到 ";
pub const MSG_AS_MSGT: &str = "原生运行时：断言 的消息需要是文字，得到 ";
pub const MSG_AS_PLAIN: &str = "原生运行时：断言失败";
pub const AS_A: &str = "原生运行时：断言失败：";
pub const MSG_AE_ARGC_LO: &str =
    "原生运行时：断言等 需要 2 或 3 个参数：断言等(左, 右) 或 断言等(左, 右, 消息)";
pub const MSG_AE_ARGC_HI: &str =
    "原生运行时：断言等 最多 3 个参数：断言等(左, 右) 或 断言等(左, 右, 消息)";
pub const MSG_AE_MSGT: &str = "原生运行时：断言等 的消息需要是文字，得到 ";
pub const AE_A: &str = "原生运行时：断言失败：左=";
pub const AE_MID: &str = " 右=";
pub const AE_SEMI: &str = "；";
pub const MSG_DEEPCYCLE: &str = "原生运行时：比较过深（上限 1000 层）";
/// D291 栈字节护栏（帧数护栏只管层数——大帧×浅递归须按字节显式 die）
pub const MSG_STACK: &str = "原生运行时：递归过深（栈空间不足）";
/// D385 运行时自管栈的档位边界 [下限, 缺省, 上限]（字节）——rt_stk_init 按
/// `TANSNOW_STACK` 取预算并夹取；缺省 4 MiB 与 D291 旧值同义。上限 4 GiB 只是
/// 虚拟地址（MAP_NORESERVE 按触页实占），实际占用由程序的递归深度决定。
pub const STACK_INIT: [i64; 3] = [256 * 1024, 4 * 1024 * 1024, 4 * 1024 * 1024 * 1024];
/// 自管栈映射在预算之外的预留——承 D291：最大单帧≈2.1 MiB 与运行时 helper 的界下裕度
pub const STACK_RESERVE: i64 = 4 * 1024 * 1024;
/// D385 帧数档位边界 [下限, 缺省, 上限]——rt_call 以 [DepthMax] 为界；缺省 2000
/// ＝`DEPTH_MAX`（与 VM frames.len() > 2000 逐数对齐），`TANSNOW_DEPTH` 可抬
pub const DEPTH_INIT: [i64; 3] = [256, DEPTH_MAX, 1 << 24];
/// D102 退役：打印超深改截断；常量保留（静态表偏移稳定）
pub const MSG_DEEPPRINT: &str = "原生运行时：打印嵌套过深（上限 64）";
pub const MSG_BUILTIN_M4B: &str = "原生运行时：该内置归 M4b（容器四内置之外）——显式诊断不静默";
// 四内置参数/类型诊断（builtins.rs 逐字；「得到 X」族同为前缀拼装）
pub const MSG_LEN_ARGC: &str = "原生运行时：长度 需要 1 个参数";
pub const MSG_LEN_TYPE: &str = "原生运行时：长度的参数需要是文字/数组/字典，得到 ";
pub const MSG_PUSH_ARGC: &str = "原生运行时：追加 需要 2 个参数：追加(数组, 值)";
pub const MSG_PUSH_TYPE: &str = "原生运行时：追加的第一个参数需要是数组，得到 ";
pub const MSG_POP_ARGC: &str = "原生运行时：弹出 需要 1 个参数";
pub const MSG_POP_TYPE: &str = "原生运行时：弹出的参数需要是数组，得到 ";
pub const MSG_POP_EMPTY: &str = "原生运行时：数组已空，无可弹出";
pub const MSG_SEG_ARGC: &str = "原生运行时：段 需要 3 个参数：段(串, 起, 止)";
pub const MSG_SEG_TYPE: &str = "原生运行时：段的第一参数需要是文字，得到 ";
pub const MSG_SEG_IDX: &str = "原生运行时：段的起止需要整数";
/// 严查收窄（2026-10-28）：VM builtins 段 的 Int 臂 to_i64 fail 同文
pub const MSG_SEG_BIG: &str = "原生运行时：段的起止过大";
// M4b 九内置诊断（builtins.rs 逐字；「得到 X」族同为前缀拼装）
pub const MSG_HAS_ARGC: &str = "原生运行时：含 需要 2 个参数：含(容器, 值或键)";
pub const MSG_HAS_TYPE: &str = "原生运行时：含的第一参数需要是数组/字典，得到 ";
pub const MSG_HAS_KEY: &str = "原生运行时：字典查键需要文字";
pub const MSG_EMPTY_ARGC: &str = "原生运行时：是空 需要 1 个参数";
pub const MSG_EMPTY_TYPE: &str = "原生运行时：是空 的参数需要容器，得到 ";
pub const MSG_TOSTR_ARGC: &str = "原生运行时：转字 需要 1 个参数";
pub const MSG_QUOTE_ARGC: &str = "原生运行时：引 需要 1 个参数";
pub const MSG_QUOTE_TYPE: &str = "原生运行时：引 的参数需要是文字，得到 ";
pub const MSG_TYPE_ARGC: &str = "原生运行时：类型 需要 1 个参数";
pub const MSG_VAL_ARGC: &str = "原生运行时：数值 需要 1 个参数";
pub const MSG_VAL_TYPE: &str = "原生运行时：数值 的参数需要是文字，得到 ";
pub const MSG_VAL_DIGIT: &str = "原生运行时：数值 需要单个数字字符";
pub const MSG_LINES_ARGC: &str = "原生运行时：拆行 需要 1 个参数";
pub const MSG_LINES_TYPE: &str = "原生运行时：拆行 的参数需要是文字，得到 ";
// ---- M9b 字符串家族（VM builtins.rs 文案逐字＋「原生运行时：」前缀）----

pub const MSG_FD_ARGC: &str = "原生运行时：查找 需要 2 个参数：查找(串, 子串)";
pub const MSG_FD_A: &str = "原生运行时：查找的第一参数需要是文字，得到 ";
pub const MSG_FD_B: &str = "原生运行时：查找的第二参数需要是文字，得到 ";
pub const MSG_SP_ARGC: &str = "原生运行时：切分 需要 2 个参数：切分(串, 分隔符)";
pub const MSG_SP_A: &str = "原生运行时：切分的第一参数需要是文字，得到 ";
pub const MSG_SP_B: &str = "原生运行时：切分的第二参数需要是文字，得到 ";
pub const MSG_SP_EMPTY: &str = "原生运行时：切分 的分隔符不能为空";
// D066 接合律（拆行/切分 的逆运算）——逐字同 builtins.rs，去掉 18B 统一前缀
pub const MSG_JN_ARGC: &str = "原生运行时：连接 需要 2 个参数：连接(数组, 分隔符)";
pub const MSG_JN_A: &str = "原生运行时：连接的第一参数需要是数组，得到 ";
pub const MSG_JN_B: &str = "原生运行时：连接的第二参数需要是文字，得到 ";
pub const MSG_JN_E: &str = "原生运行时：连接 的元素需要是文字，得到 ";
// D068 警告通道（非致命）：文案逐字同 builtins.rs，行号尾复用 S_LINE_PRE/SUF
pub const W_PRE: &str = "警告：";
pub const MSG_WN_ARGC: &str = "原生运行时：警告 需要 2 个参数：警告(消息, 行号)";
pub const MSG_WN_A: &str = "原生运行时：警告的第一参数需要是文字，得到 ";
pub const MSG_WN_B: &str = "原生运行时：警告 的行号需要是数，得到 ";
// D170 写错流（第 47 对）：stderr 裸写——文案逐字同 builtins.rs
pub const MSG_WS_ARGC: &str = "原生运行时：写错流 需要 1 个参数：写错流(文字)";
pub const MSG_WS_TYPE: &str = "原生运行时：写错流 的参数需要是文字，得到 ";
// D175 文件系统面一：文案逐字同 builtins.rs
pub const MSG_DELF_ARGC: &str = "原生运行时：删文件 需要 1 个参数：删文件(名)";
pub const MSG_DELF_TYPE: &str = "原生运行时：删文件 的参数需要是文字，得到 ";
pub const MSG_DELF_FAIL: &str = "原生运行时：删文件失败";
pub const MSG_MKD_ARGC: &str = "原生运行时：建目录 需要 1 个参数：建目录(名)";
pub const MSG_MKD_TYPE: &str = "原生运行时：建目录 的参数需要是文字，得到 ";
pub const MSG_MKD_FAIL: &str = "原生运行时：建目录失败";
pub const MSG_RMD_ARGC: &str = "原生运行时：删目录 需要 1 个参数：删目录(名)";
pub const MSG_RMD_TYPE: &str = "原生运行时：删目录 的参数需要是文字，得到 ";
pub const MSG_RMD_FAIL: &str = "原生运行时：删目录失败";
pub const MSG_REN_ARGC: &str = "原生运行时：改名 需要 2 个参数：改名(旧, 新)";
pub const MSG_REN_A: &str = "原生运行时：改名的第一参数需要是文字，得到 ";
pub const MSG_REN_B: &str = "原生运行时：改名的第二参数需要是文字，得到 ";
pub const MSG_REN_FAIL: &str = "原生运行时：改名失败";
pub const MSG_LD_ARGC: &str = "原生运行时：列目录 需要 1 个参数：列目录(路径)";
pub const MSG_LD_TYPE: &str = "原生运行时：列目录 的参数需要是文字，得到 ";
pub const MSG_LD_FAIL: &str = "原生运行时：列目录失败";
pub const MSG_EX_ARGC: &str = "原生运行时：判在 需要 1 个参数：判在(路径)";
pub const MSG_EX_TYPE: &str = "原生运行时：判在 的参数需要是文字，得到 ";
pub const MSG_SD_ARGC: &str = "原生运行时：是目录 需要 1 个参数：是目录(路径)";
pub const MSG_SD_TYPE: &str = "原生运行时：是目录 的参数需要是文字，得到 ";
pub const MSG_SF_ARGC: &str = "原生运行时：是文件 需要 1 个参数：是文件(路径)";
pub const MSG_SF_TYPE: &str = "原生运行时：是文件 的参数需要是文字，得到 ";
// —— D179 程序环境面（第 56–58 对；builtins.rs 逐字同源＋「原生运行时：」前缀）——
pub const MSG_GC_ARGC: &str = "原生运行时：当前目录 不需要参数：当前目录()";
pub const MSG_GC_FAIL: &str = "原生运行时：当前目录失败";
pub const MSG_GC_UTF8: &str = "原生运行时：当前目录不是 UTF-8，请转存 UTF-8 后重试";
pub const MSG_EV_ARGC: &str = "原生运行时：环境变量 需要 1 或 2 个参数：环境变量(名, 缺省)";
pub const MSG_EV_TYPE: &str = "原生运行时：环境变量 的第一参数需要是文字，得到 ";
pub const MSG_EV_UTF8: &str = "原生运行时：环境变量的值不是 UTF-8，请转存 UTF-8 后重试";
pub const MSG_EL_ARGC: &str = "原生运行时：环境列 不需要参数：环境列()";
// —— D180 文件系统面四（第 59–61 对——符号链接与度量）——
pub const MSG_IL_ARGC: &str = "原生运行时：是链接 需要 1 个参数：是链接(路径)";
pub const MSG_IL_TYPE: &str = "原生运行时：是链接 的参数需要是文字，得到 ";
pub const MSG_RDLK_ARGC: &str = "原生运行时：读链接 需要 1 个参数：读链接(路径)";
pub const MSG_RDLK_TYPE: &str = "原生运行时：读链接 的参数需要是文字，得到 ";
pub const MSG_RDLK_FAIL: &str = "原生运行时：读链接失败";
pub const MSG_RDLK_UTF8: &str = "原生运行时：读链接的目标不是 UTF-8，请转存 UTF-8 后重试";
pub const MSG_FS_ARGC: &str = "原生运行时：文件大小 需要 1 个参数：文件大小(路径)";
pub const MSG_FS_TYPE: &str = "原生运行时：文件大小 的参数需要是文字，得到 ";
pub const MSG_FS_FAIL: &str = "原生运行时：取大小失败";
pub const MSG_MT_ARGC: &str = "原生运行时：修改时间 需要 1 个参数：修改时间(路径)";
pub const MSG_MT_TYPE: &str = "原生运行时：修改时间 的参数需要是文字，得到 ";
pub const MSG_MT_FAIL: &str = "原生运行时：取修改时间失败";
pub const MSG_CD_ARGC: &str = "原生运行时：改目录 需要 1 个参数：改目录(路径)";
pub const MSG_CD_TYPE: &str = "原生运行时：改目录 的参数需要是文字，得到 ";
pub const MSG_CD_FAIL: &str = "原生运行时：改目录失败";
// D193 权限谓词（第 64/65/66 对——与 EX/SD/SF/CD 同族 argc/type 形；错误文表序同位）
pub const MSG_RDBL_ARGC: &str = "原生运行时：可读 需要 1 个参数：可读(路径)";
pub const MSG_RDBL_TYPE: &str = "原生运行时：可读 的参数需要是文字，得到 ";
pub const MSG_WRBL_ARGC: &str = "原生运行时：可写 需要 1 个参数：可写(路径)";
pub const MSG_WRBL_TYPE: &str = "原生运行时：可写 的参数需要是文字，得到 ";
pub const MSG_XECL_ARGC: &str = "原生运行时：可执行 需要 1 个参数：可执行(路径)";
pub const MSG_XECL_TYPE: &str = "原生运行时：可执行 的参数需要是文字，得到 ";
// D196 进程面（第 67 对——与 EX/SD/CD 同族 argc/type 形）
pub const MSG_RUN_ARGC: &str = "原生运行时：运行 需要 2 到 5 个参数：运行(程序, 参数表, 环境表, 目录, 输入)";
pub const MSG_RUN_TYPE: &str = "原生运行时：运行 的第一参数需要是文字，得到 ";
pub const MSG_RUN_ATYPE: &str = "原生运行时：运行 的参数表需要是数组，得到 ";
pub const MSG_RUN_ETYP: &str = "原生运行时：运行 的参数表需要是文字数组，得到 ";
pub const MSG_RUN_FAIL: &str = "原生运行时：运行失败";
// D213 出口族（第 70 对——消息名 出口；EXX_WIN 前缀 出口失败 → 码 出口失败）
pub const MSG_RUN_UTF8: &str = "原生运行时：输出不是 UTF-8，请转存 UTF-8 后重试";
// D201 运行选项（环境表＋目录——签名 2→4；与 RUN 块同族 argc/type 形）
pub const MSG_RUN_DIR: &str = "原生运行时：运行目录无效";
pub const MSG_RUN_PTYP: &str = "原生运行时：运行 的环境表需要是数组，得到 ";
pub const MSG_RUN_PITYP: &str = "原生运行时：运行 的环境表项需要是数组，得到 ";
pub const MSG_RUN_PITEM: &str = "原生运行时：运行 的环境表项需要是数组（两元素 [名, 值]）";
pub const MSG_EXX_ARGC: &str = "原生运行时：出口 需要 2 到 4 个参数：出口(程序, 参数表, 环境表, 目录)";
pub const MSG_EXX_TYPE: &str = "原生运行时：出口 的第一参数需要是文字，得到 ";
pub const MSG_EXX_ATYPE: &str = "原生运行时：出口 的参数表需要是数组，得到 ";
pub const MSG_EXX_ETYP: &str = "原生运行时：出口 的参数表需要是文字数组，得到 ";
pub const MSG_EXX_PTYP: &str = "原生运行时：出口 的环境表需要是数组，得到 ";
pub const MSG_EXX_PITYP: &str = "原生运行时：出口 的环境表项需要是数组，得到 ";
pub const MSG_EXX_PITEM: &str = "原生运行时：出口 的环境表项需要是数组（两元素 [名, 值]）";
pub const MSG_EXX_DTYPE: &str = "原生运行时：出口 的目录需要是文字，得到 ";
pub const MSG_EXX_DIR: &str = "原生运行时：出口目录无效";
pub const MSG_EXX_FAIL: &str = "原生运行时：出口失败";
// D213 审查修复：出口 环境表项名/值类型错——消息名随内置（宿主 spawn_args
// name 参数化同文）；曾复用 RUN_PNTYP/PVTYP 致原生/镜像印「运行」与宿主分裂
pub const MSG_EXX_PNTYP: &str = "原生运行时：出口 的环境表项名需要是文字，得到 ";
pub const MSG_EXX_PVTYP: &str = "原生运行时：出口 的环境表项值需要是文字，得到 ";
pub const MSG_RUN_PNTYP: &str = "原生运行时：运行 的环境表项名需要是文字，得到 ";
pub const MSG_RUN_PVTYP: &str = "原生运行时：运行 的环境表项值需要是文字，得到 ";
pub const MSG_RUN_DTYPE: &str = "原生运行时：运行 的目录需要是文字，得到 ";
pub const MSG_RUN_ITYP: &str = "原生运行时：运行 的输入需要是文字，得到 ";
// D200 环境写面（第 68/69 对——设/删；名先验：非空/无 =/无 NUL，值只验 NUL）
pub const MSG_SE_ARGC: &str = "原生运行时：设环境变量 需要 2 个参数：设环境变量(名, 值)";
pub const MSG_SE_NTYPE: &str = "原生运行时：设环境变量 的名需要是文字，得到 ";
pub const MSG_SE_VTYPE: &str = "原生运行时：设环境变量 的值需要是文字，得到 ";
pub const MSG_UE_ARGC: &str = "原生运行时：删环境变量 需要 1 个参数：删环境变量(名)";
pub const MSG_UE_NTYPE: &str = "原生运行时：删环境变量 的名需要是文字，得到 ";
pub const MSG_ENV_EMPTY: &str = "原生运行时：环境变量名不能为空";
pub const MSG_ENV_EQ: &str = "原生运行时：环境变量名不能包含 =";
pub const MSG_ENV_NUL: &str = "原生运行时：环境变量名或值不能包含 NUL";
// D072 转码：与 字符 同族文案（单字符文字才受）
pub const MSG_OD_ARGC: &str = "原生运行时：转码 需要 1 个参数";
pub const MSG_OD_STR: &str = "原生运行时：转码 的参数需要是文字，得到 ";
pub const MSG_OD_ONE: &str = "原生运行时：转码 的参数需要是单字符文字";
// D108 排序（第 42 对）：argc 与第一参数类型诊断（键函数形随 D108b）
pub const MSG_ST_ARGC: &str = "原生运行时：排序 需要 1 个参数：排序(数组)";
pub const MSG_ST_ARGC3: &str = "原生运行时：排序 最多 2 个参数：排序(数组) 或 排序(数组, 键函数)";
pub const MSG_ST_A: &str = "原生运行时：排序的第一参数需要是数组，得到 ";
pub const MSG_ST_KEY: &str = "原生运行时：排序的第二参数需要是函数，得到 ";
// D069：零参内置的实参守卫（与其余内置同权——多余实参显式停）
pub const MSG_CK_ARGC: &str = "原生运行时：时钟 不需要参数";
pub const MSG_AR_ARGC: &str = "原生运行时：参数表 不需要参数";
pub const MSG_RP_ARGC: &str = "原生运行时：替换 需要 3 个参数：替换(串, 旧, 新)";
pub const MSG_RP_A: &str = "原生运行时：替换的第一参数需要是文字，得到 ";
pub const MSG_RP_B: &str = "原生运行时：替换的第二参数需要是文字，得到 ";
pub const MSG_RP_C: &str = "原生运行时：替换的第三参数需要是文字，得到 ";
pub const MSG_RP_EMPTY: &str = "原生运行时：替换 的旧串不能为空";
pub const MSG_TM_ARGC: &str = "原生运行时：去空白 需要 1 个参数";
pub const MSG_TM_A: &str = "原生运行时：去空白 的参数需要是文字，得到 ";
pub const MSG_UP_ARGC: &str = "原生运行时：大写 需要 1 个参数";
pub const MSG_UP_A: &str = "原生运行时：大写 的参数需要是文字，得到 ";
pub const MSG_LO_ARGC: &str = "原生运行时：小写 需要 1 个参数";
pub const MSG_LO_A: &str = "原生运行时：小写 的参数需要是文字，得到 ";
pub const MSG_SW_ARGC: &str = "原生运行时：开头是 需要 2 个参数：开头是(串, 前缀)";
pub const MSG_SW_A: &str = "原生运行时：开头是的第一参数需要是文字，得到 ";
pub const MSG_SW_B: &str = "原生运行时：开头是的第二参数需要是文字，得到 ";
pub const MSG_EW_ARGC: &str = "原生运行时：结尾是 需要 2 个参数：结尾是(串, 后缀)";
pub const MSG_EW_A: &str = "原生运行时：结尾是的第一参数需要是文字，得到 ";
pub const MSG_EW_B: &str = "原生运行时：结尾是的第二参数需要是文字，得到 ";
// M9b-2 文转数（VM builtins.rs 文案逐字＋前缀；浮点缓付随 M9b-3 正确舍入算法）
pub const MSG_TN_ARGC: &str = "原生运行时：文转数 需要 1 个参数";
pub const MSG_TN_A: &str = "原生运行时：文转数 的参数需要是文字，得到 ";
pub const MSG_TN_BAD: &str = "原生运行时：文转数 需要合法的数";

/// M9b-3：浮点溢出（VM builtins「浮点超出范围」子串逐字，D042）
pub const MSG_TN_OVF: &str = "原生运行时：浮点超出范围";
// ---- S5-1 位运算内置族（VM builtins.rs 文案逐字＋「原生运行时：」前缀）----
// i64 域契约：BIG → 「64 位内的整数」（值无关）；余者 → 「需要整数」（平实文，
// 段/随机 同款）；位数域 0..=63；左移越界显式 die（不静默丢位）
pub const MSG_BD_ARGC: &str = "原生运行时：位与 需要 2 个参数：位与(数, 数)";
pub const MSG_BD_BIG: &str = "原生运行时：位与 的参数需要 64 位内的整数";
pub const MSG_BD_INT: &str = "原生运行时：位与 的参数需要整数";
pub const MSG_IO_ARGC: &str = "原生运行时：位或 需要 2 个参数：位或(数, 数)";
pub const MSG_IO_BIG: &str = "原生运行时：位或 的参数需要 64 位内的整数";
pub const MSG_IO_INT: &str = "原生运行时：位或 的参数需要整数";
pub const MSG_XO_ARGC: &str = "原生运行时：位异或 需要 2 个参数：位异或(数, 数)";
pub const MSG_XO_BIG: &str = "原生运行时：位异或 的参数需要 64 位内的整数";
pub const MSG_XO_INT: &str = "原生运行时：位异或 的参数需要整数";
pub const MSG_NT_ARGC: &str = "原生运行时：位反 需要 1 个参数";
pub const MSG_NT_BIG: &str = "原生运行时：位反 的参数需要 64 位内的整数";
pub const MSG_NT_INT: &str = "原生运行时：位反 的参数需要整数";
pub const MSG_SL_ARGC: &str = "原生运行时：左移 需要 2 个参数：左移(数, 位数)";
pub const MSG_SL_BIG: &str = "原生运行时：左移 的参数需要 64 位内的整数";
pub const MSG_SL_INT: &str = "原生运行时：左移 的参数需要整数";
pub const MSG_SL_BITS: &str = "原生运行时：左移 的位数需要 0..63 的整数";
pub const MSG_SL_OVF: &str = "原生运行时：左移 超出 64 位范围";
pub const MSG_SR_ARGC: &str = "原生运行时：右移 需要 2 个参数：右移(数, 位数)";
pub const MSG_SR_BIG: &str = "原生运行时：右移 的参数需要 64 位内的整数";
pub const MSG_SR_INT: &str = "原生运行时：右移 的参数需要整数";
pub const MSG_SR_BITS: &str = "原生运行时：右移 的位数需要 0..63 的整数";
// ---- S5-1 字节 IO（数组当字节缓冲；D047 同款原样落盘）----
pub const MSG_WB_ARGC: &str = "原生运行时：写字节 需要 2 个参数：写字节(名, 字节组)";
pub const MSG_WB_NAME: &str = "原生运行时：写字节 的文件名需要是文字，得到 ";
pub const MSG_WB_CONT: &str = "原生运行时：写字节 的内容需要是数组，得到 ";
pub const MSG_WB_BYTE: &str = "原生运行时：写字节 的字节需要 0..255 的整数";
pub const MSG_WB_FAIL: &str = "原生运行时：写字节失败";
pub const MSG_RB_ARGC: &str = "原生运行时：读字节 需要 1 个参数";
pub const MSG_RB_NAME: &str = "原生运行时：读字节 的文件名需要是文字，得到 ";
pub const MSG_RB_FAIL: &str = "原生运行时：读字节失败";
// ---- S5-1 字符（码点→单字符；0..=0x10FFFF 且非代理区）----
pub const MSG_CH_ARGC: &str = "原生运行时：字符 需要 1 个参数";
pub const MSG_CH_BIG: &str = "原生运行时：字符 的码点需要 64 位内的整数";
pub const MSG_CH_INT: &str = "原生运行时：字符 的参数需要整数";
pub const MSG_CH_RANGE: &str = "原生运行时：字符 的码点超出 Unicode 范围";
// M4d 六内置诊断（builtins.rs 逐字；失败类 VM 含 io::Error 文案——原生取前缀同键，
// 台账：errno 文案差异；D090 统一 UTF-8、D087 去 4096 护栏、D091 动态读＋NUL 守卫）
pub const MSG_WF_ARGC: &str = "原生运行时：写文件 需要 2 个参数：写文件(名, 内容)";
pub const MSG_WF_NAME: &str = "原生运行时：文件名需要是文字，得到 ";
pub const MSG_WF_CONT: &str = "原生运行时：内容需要是文字，得到 ";
pub const MSG_WF_FAIL: &str = "原生运行时：写文件失败";
/// D091：路径字符串内部 NUL 必须拒绝——open 以 C 串读名，NUL 会把
/// `a\0junk` 静默截成 `a`（VM 的 std::fs 路径会拒绝；四 open 点共用）。
pub const MSG_PATH_NUL: &str = "原生运行时：文件名不能包含 NUL";
pub const MSG_RF_ARGC: &str = "原生运行时：读文件 需要 1 个参数";
pub const MSG_RF_NAME: &str = "原生运行时：文件名需要是文字，得到 ";
pub const MSG_RF_FAIL: &str = "原生运行时：读文件失败";
pub const MSG_RL_FAIL: &str = "原生运行时：读行失败";
pub const MSG_RL_ARGC: &str = "原生运行时：读行 不需要参数";
pub const MSG_RF_UTF8: &str = "原生运行时：文件不是 UTF-8，请转存 UTF-8 后重试";
pub const MSG_SI_UTF8: &str = "原生运行时：标准输入不是 UTF-8，请转成 UTF-8";
pub const MSG_RL_EOF: &str = "原生运行时：读行：已到输入末尾";
pub const MSG_STDIN_ARGC: &str = "原生运行时：标准输入 不需要参数";
pub const MSG_STDIN_FAIL: &str = "原生运行时：标准输入失败";
pub const MSG_SEED_ARGC: &str = "原生运行时：设种子 需要 1 个参数";
pub const MSG_SEED_TYPE: &str = "原生运行时：设种子 需要整数";
pub const MSG_RND_ARGC: &str = "原生运行时：随机 需要 2 个参数：随机(下, 上)";
pub const MSG_RND_LO: &str = "原生运行时：随机 的下界需要整数";
pub const MSG_RND_HI: &str = "原生运行时：随机 的上界需要整数";
pub const MSG_RND_RANGE: &str = "原生运行时：随机的下界大于上界";
pub const MSG_RND_SPAN: &str = "原生运行时：随机的范围过大";
// LCG 常数（builtins.rs 逐位同源）
pub const LCG_GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
pub const LCG_MUL: u64 = 6364136223846793005;
pub const LCG_ADD: u64 = 1442695040888963407;
// 动态拼装段（下标越界 / 字典缺键 / 段越界）
pub const IX_A: &str = "原生运行时：数组下标越界：";
pub const IX_B: &str = "（长度 ";
pub const IX_C: &str = "）";
pub const DKEY_A: &str = "原生运行时：字典没有键：";
/// D179：环境变量缺名动态片（码=键缺失——与字典缺键 W01 同构；文案按站点）
pub const EV_A: &str = "原生运行时：环境变量不存在：";
pub const SEG_A: &str = "原生运行时：段 越界：";
pub const SEG_MID: &str = "..";
pub const SEG_B: &str = "（长度 ";
pub const SEG_C: &str = "）";
// 类型名静态串（rt_die_typ 拼装「得到 X」族用；「空」复用 S_NULL）
pub const S_T_NUM: &str = "数";
pub const S_T_STR: &str = "文字";
pub const S_T_BOOL: &str = "真假值";
pub const S_T_ARR: &str = "数组";
pub const S_T_DICT: &str = "字典";
pub const S_T_FN: &str = "函数";
// 打印形（D034）：内置函数 repr
pub const S_BUILTIN: &str = "〈内置函数〉";

/// 深相等防环护栏（VM 为已访集合——差异记台账：仅互套循环结构可达，题集不可达）
pub const DEEPCYCLE_MAX: i64 = 1000;
/// D397：深相等已访对哈希混合常数（x86／A64 同式：
/// h=((pa>>4)·K1)⊕((pf>>4)·K2)；h^=h>>29；idx=h∧mask——容器 16 字节对齐，先去低位）
const DQ_K1: u64 = 0x9E37_79B9_7F4A_7C15;
const DQ_K2: u64 = 0xC2B2_AE3D_27D4_EB4F;

/// 帧深护栏（与 VM frames.len() > 2000 逐数对齐——含 main 帧）
pub const DEPTH_MAX: i64 = 2000;

// ---- M5a：乘方（i64 域——升格/浮点 powf 归 M5b，§六之十一）----
pub const MSG_POW_EXP: &str = "原生运行时：指数过大";

/// M7：非整值浮点指数显式 die（与 VM ops::powf_shared 文案子串一致）
pub const MSG_POW_FEXP: &str = "原生运行时：浮点乘方：指数须为整数（非整指数缓付）";
pub const MSG_POW_EST: &str = "原生运行时：结果过大，建议拆步计算";
/// VM ops::big_to_f64 的域外文案逐字（unwrap_or(inf) + is_infinite → Err）
pub const MSG_TOOF64: &str = "原生运行时：数值过大，超出浮点范围";
// ---- M5b bignum（§六之十一）：BigObj＝StrObj 头复用（sign@0/nlimbs@8/limbs[u32]@16 LE）
pub const TAG_BIG: u64 = 10; // bignum（M5b；承袭退役的 TAG_ITER 号位——_ITER 从未被产码使用）
pub const BIG_SIGN: i32 = 0;
pub const BIG_N: i32 = 8;
pub const BIG_LIMBS: i32 = 16;
// VM 特例族与围栏（ops.rs pow 逐字）：0^0=1、0^正=0、1^x=1、(−1)^奇偶；
// i64 快速幂 checked——溢出升格 BIG（M5b 兑现；旧 cg_big 死码 M8 退役）

// ---- M4c 尝试栈（§六之八）----
/// 尝试记录容量（VM 为动态 Vec 无此限——台账：2001 递归护栏先死，题集不可达）
pub const TRY_CAP: u64 = 1024;
/// 记录五元组字节长：{rsp, rbp, catch_addr, depth, curinfo}
pub const TRY_REC: i32 = 40;
pub const MSG_TRYSO: &str = "原生运行时：尝试嵌套过深（护栏 1024）";
/// 诊断消息统一前缀（18B）——接住绑定为裸消息（VM d.msg 同形），存前剥离
pub const PREFIX: &str = "原生运行时：";
/// 行号尾（D064：与 VM `（第 N 行）` 逐字同形）——只在 die_hard 追加，接住路径不带
pub const S_LINE_PRE: &str = "（第 ";
pub const S_LINE_SUF: &str = " 行）";
// D212 调用栈块（D208 diag.render 逐字同文——原生面无源无 caret，只印帧块）
pub const TRACE_HEAD: &str = "\n调用栈（内→外）：";
pub const TRACE_PRE: &str = "\n  于 ";
pub const TRACE_MID: &str = " 第 ";
pub const TRACE_SUF: &str = " 行";
pub const TRACE_OMIT_PRE: &str = "\n  …（共 ";
pub const TRACE_OMIT_SUF: &str = " 帧）";
/// 帧名兜底（VM trace 同词汇：主 proto→主；匿名 FnLit→匿名——name_len==0 时按
/// info 是否 ProtoInfo 0 分形）
pub const TRACE_NAME_MAIN: &str = "主";
pub const TRACE_NAME_ANON: &str = "匿名";

// ---- ProtoInfo 字段偏移（rodata；cgen 写入、rt_call 读取） ----
pub const INF_ENTRY: i32 = 0; // 函数代码入口（绝对地址）
pub const INF_NPARAMS: i32 = 8;
pub const INF_NREGS: i32 = 16;
pub const INF_UPOFF: i32 = 24; // upvalue 槽基址（rbp 相对，负）
pub const INF_NUPS: i32 = 32;
pub const INF_CELLS: i32 = 40; // 0=平铺帧 1=cell 帧
pub const INF_TOOMANY_PTR: i32 = 48;
pub const INF_TOOMANY_LEN: i32 = 56;
pub const INF_NAME_PTR: i32 = 64;
pub const INF_NAME_LEN: i32 = 72;
/// D212：语句锚表（(u32 ip_offset, u32 行) 有序对——cgen 从 Ins::Line 站点零成本拼装）
pub const INF_ANCH_PTR: i32 = 80;
pub const INF_ANCH_CNT: i32 = 88;
/// 代码域上界（ret ip ∈ [ENTRY, CODE_END) 判定——proto 收尾标签回填）
pub const INF_CODE_END: i32 = 96;
/// ProtoInfo 总长（字节）
pub const INF_SIZE: u32 = 112;

// ClosureObj：rc@+0 info*@+8 nups@+16 ups[]@+24（cell 指针，逐 8B）
pub const CLOS_INFO: i32 = 8;
pub const CLOS_NUPS: i32 = 16;
pub const CLOS_UPS: i32 = 24;
// CellObj：rc@+0 Val.tag@+8 Val.payload@+16
pub const CELL_TAG: i32 = 8;
pub const CELL_PAY: i32 = 16;

// 诊断文案（UTF-8；经 rt_die 走 fd 2 + exit 127——显式不静默）
pub const MSG_TYPE: &str = "原生运行时：M2 打印只支持 数/文字/真假";
pub const MSG_OOM: &str = "原生运行时：堆耗尽";
// D260-1a：rt_write 诊断尾（一次性裸写 fd 2——自身失败仍静默 127）
pub const RW_ERR_PRE: &str = "原生运行时：写入失败（errno ";
pub const RW_ERR_SUF: &str = "）\n";
// M8 收官：MSG_SMALL/MSG_BIG 随 fB 段 BigObj 通道退役（浮点打印全域化——旧域外
// 诊断无产出点；「整数超出 i64」的 cgen 死码 cg_big 同轮退役）
pub const MSG_FLT_INTERNAL: &str = "原生运行时：浮点格式化内部错误（不可达，请上报）";
// cgen 侧诊断——严查 2026-10-28 退役：MSG_REDEF/MSG_NEG/MSG_COND/MSG_ADDTYPE/
// MSG_NUMTYPE/MSG_CMPTYPE/MSG_LOOPVAR/MSG_LIMNUM/MSG_CALL_NUM~NULL 九族静态短
// 文案（三端不同文）全部改线为 MSG_*_T/PAIR_* 动态对名（带名诊断走 raws）
// —— 严查三端同文（2026-10-28）：VM 动态文案族的_NATIVE 常量（尾随「，得到 」/
// 「（得到 」形——rt_die_typ/rt_die_suf 拼装；旧静态短文案随 cgen 站点改线退役）
pub const MSG_NEG_T: &str = "原生运行时：负号只能用于数，得到 ";
pub const MSG_NOT_T: &str = "原生运行时：非 只能用于真假值，得到 ";
pub const MSG_LOOPVAR_T: &str = "原生运行时：循环变量需要整数，得到 ";
pub const MSG_COND_A: &str = "原生运行时：条件 的条件必须是真假值（得到 ";
pub const MSG_COND_B: &str = "）——你是不是想写 长度(x) > 0？";
pub const MSG_CALL_T: &str = "原生运行时：只能调用函数，得到 ";
// 二元类型对（rt_die_pair：pre + 名(A) + " 与 " + 名(B) + suf）——ops.rs 逐字
pub const PAIR_ADD_A: &str = "原生运行时：+ 不能连接 ";
pub const PAIR_ADD_B: &str = "——文字混排请用模板槽";
pub const PAIR_SUB_A: &str = "原生运行时：- 只能用于数（";
pub const PAIR_MUL_A: &str = "原生运行时：* 只能用于数（";
pub const PAIR_DIV_A: &str = "原生运行时：除法只能用于数（";
pub const PAIR_IDIV_A: &str = "原生运行时：整除/取余只能用于数（";
pub const PAIR_POW_A: &str = "原生运行时：^ 只能用于数（";
pub const PAIR_CMP_A: &str = "原生运行时：";
pub const PAIR_CMP_B: &str = " 不能比大小";
// D109：格式化（保留/取整——第 43/44 对）
pub const MSG_KE_ARGC: &str = "原生运行时：保留 需要 2 个参数：保留(数, 位)";
pub const MSG_KE_NTYPE: &str = "原生运行时：保留 的位数需要整数";
pub const MSG_KE_NDOM: &str = "原生运行时：保留 的位数需要 0..1000 的整数";
pub const MSG_KE_TYPE: &str = "原生运行时：保留 的第一参数需要是数，得到 ";
pub const MSG_RN_ARGC: &str = "原生运行时：取整 需要 1 个参数";
pub const MSG_RN_TYPE: &str = "原生运行时：取整 的参数需要是数，得到 ";
// D106：同类容器排序与树/VM 教学文案同文（曾 die_pair 通用对名「X 与 X 不能比大小」）
pub const MSG_ARR_CMP: &str = "原生运行时：数组之间只能判相等";
pub const MSG_DICT_CMP: &str = "原生运行时：字典之间只能判相等";
// M2 运算/控制流诊断
pub const MSG_DIV0: &str = "原生运行时：除以零";
pub const MSG_FLTOVF: &str = "原生运行时：浮点结果溢出";
pub const MSG_RANGETYP: &str = "原生运行时：循环的起止必须是整数";
pub const MSG_BOOLEQ: &str = "原生运行时：真假值只能判相等";
// 递归过深（动态拼装：A + 层数 + B + 顶层名 + C；名字空 → "?'）
pub const DEEP_A: &str = "原生运行时：递归过深（栈 ";
pub const DEEP_B: &str = " 层，顶层 ";
pub const DEEP_C: &str = "）";
pub const S_QM: &str = "?";
pub const S_NULL: &str = "空";
/// rt_die_pair 的名字分隔（VM 文案「X 与 Y」逐字）
pub const S_AND: &str = " 与 ";
pub const FN_PREFIX: &str = "〈函数 ";
pub const FN_SUFFIX: &str = "〉";
/// D259-6：转 pub——A64 rt 浮点机静串单源（flt_to_buf 特殊值四形与 x86 同字）
pub const S_ZERO: &str = "0";
pub const S_NAN: &str = "NaN";
pub const S_INF: &str = "inf";
pub const S_NINF: &str = "-inf";
pub const S_TRUE: &str = "true";
pub const S_FALSE: &str = "false";

/// 带标签/数据重定位的发射器（runtime 与 cgen 共用）
pub struct Em {
    pub e: Enc,
    uid: u32,
    labels: std::collections::HashMap<String, u32>,
    /// 立标插入序（labels_debug 的同偏移稳定序依据——HashMap 遍历序不可复现）
    labels_order: Vec<String>,
    /// rel32 修正（at=操作码位；jcc 已 +1 对齐——imm 恒在 at+1..at+5）
    pub code_fix: Vec<(u32, String)>,
    /// mov r,imm64 占位 → 代码标签绝对地址（M4c：接住块地址装载；公式同 RoFix::CodeLabel）
    pub code_abs_fix: Vec<(u32, String)>,
    /// mov r,imm64 占位（imm 位于 off..off+8）→ 数据符号
    pub data_fix: Vec<(u32, DataSym)>,
    /// D307 产码账本：非重定位的符号化立即数站点（RawLen/LitLen/StaticLen）
    pub ref_sites: Vec<RefSite>,
}

impl Em {
    pub fn new() -> Self {
        Em {
            e: Enc::new(),
            uid: 0,
            labels: Default::default(),
            labels_order: Vec::new(),
            code_fix: vec![],
            code_abs_fix: vec![],
            data_fix: vec![],
            ref_sites: vec![],
        }
    }
    // 发射序唯一号（诊断标签后缀——与代码布局脱钩，自举 cgen 同序复刻）
    pub fn uid(&mut self) -> u32 {
        self.uid += 1;
        self.uid
    }
    pub fn label(&mut self, name: &str) {
        // D118：重定义显式停——曾静默覆写（ds_lp 死函回跳被活函劫持即此机制温床，
        // 测试全绿仍带伤；标签名随 pid/uid 系统化生成，重复＝发射器 bug＝fail loud）。
        // 悬空引用已由 resolve→ldd 的 panic 覆盖——标签图自此双向闭合。
        if self.labels.contains_key(name) {
            panic!("标签重复定义：{}", name);
        }
        self.labels_order.push(name.to_string());
        self.labels.insert(name.to_string(), self.e.len());
    }
    pub fn ldd(&mut self, name: &str) -> u32 {
        *self
            .labels
            .get(name)
            .unwrap_or_else(|| panic!("未知标签 {}", name))
    }
    pub fn jmp(&mut self, to: &str) {
        let at = self.e.jmp_rel32();
        self.code_fix.push((at, to.to_string()));
    }
    pub fn jcc(&mut self, cc: Cc, to: &str) {
        let at = self.e.jcc_rel32(cc);
        // 0F 8x 的 rel32 在 at+2（0F 占 at，8x 占 at+1）——统一回填公式按「imm 起点 +5 = 指令尾」
        self.code_fix.push((at + 1, to.to_string()));
    }
    pub fn call(&mut self, to: &str) {
        let at = self.e.call_rel32();
        self.code_fix.push((at, to.to_string()));
    }
    /// mov r, 代码标签绝对地址（M4c：TryPush 装载接住块地址；布局后回填 imm64）
    pub fn addr_of(&mut self, r: R, to: &str) {
        self.e.mov_r_imm64(r, 0);
        let at = self.e.len() - 8;
        self.code_abs_fix.push((at, to.to_string()));
    }
    /// mov r, 数据符号地址（布局后回填 imm64）
    pub fn mov_r_sym(&mut self, r: R, s: DataSym) {
        self.e.mov_r_imm64(r, 0);
        let at = self.e.len() - 8;
        self.data_fix.push((at, s));
    }
    /// mov r, imm32（符号化长度：D307 产码账本记录站点，布局后清零比对）
    pub fn mov_r_ref32(&mut self, r: R, kind: RefKind, v: i32) {
        self.e.mov_r_imm32(r, v);
        let at = self.e.len() - 4;
        self.ref_sites.push(RefSite {
            at,
            width: 4,
            kind,
        });
    }
    /// 代码标签/调用回填（main 发射完毕后调用一次）
    pub fn resolve(&mut self) {
        let fix = std::mem::take(&mut self.code_fix);
        for (at, to) in fix {
            let t = self.ldd(&to);
            self.e.patch_rel32(at, t);
        }
        // 代码标签绝对地址（M4c）——公式与 mod.rs RoFix::CodeLabel 同源
        let fix = std::mem::take(&mut self.code_abs_fix);
        for (at, to) in fix {
            let t = self.ldd(&to) as u64;
            let abs = super::elf::BASE + super::elf::HDR + t;
            self.e.patch_abs64(at, abs);
        }
    }

    /// 标签表快照（TANSNOW_LABELMAP 排障用——标签→代码偏移）
    /// 标签表快照（TANSNOW_LABELMAP 排障与产码之眼用）——按偏移稳定排序，
    /// 同偏移按立标插入序（HashMap 遍历序不可复现，--code 对拍要求全序确定）
    pub fn labels_debug(&self) -> Vec<(String, u32)> {
        let mut v: Vec<(String, u32)> = self
            .labels_order
            .iter()
            .filter_map(|n| self.labels.get(n).map(|a| (n.clone(), *a)))
            .collect();
        v.sort_by_key(|(_, a)| *a);
        v
    }
}

impl Default for Em {
    fn default() -> Self {
        Self::new()
    }
}

// rt_flt_to_buf 栈帧（rbp 相对负位移；-8 让位于被调保存的 r15——M2 教训）
const O_M0: i32 = -16;
const O_K0: i32 = -24;
const O_M: i32 = -32;
const O_K: i32 = -40;
const O_T: i32 = -48;
const O_D: i32 = -56;
const O_N: i32 = -64;
const O_J: i32 = -72;
const O_E2: i32 = -80;
const O_SIGN: i32 = -88;
const O_ND: i32 = -96; // 输出阶段=位数；round_trips 阶段借用=lo
const O_PTR: i32 = -104; // 输出阶段=digits 起点；round_trips 阶段借用=hi
const O_SCR: i32 = -112; // cut / p / even
const O_TM: i32 = -120; // t−1（fold 起点）
const O_E: i32 = -168; // u384 E（48B）
const O_L: i32 = -216; // u384 L
const O_RLO: i32 = -264; // u384 Rlo
const O_RHI: i32 = -312; // u384 Rhi
const O_DIG: i32 = -432; // 数字数组（120B）
const O_BUF: i32 = -560; // 输出缓冲（128B）
const O_TMP: i32 = -592; // itoa 暂存（32B）
                         // —— M8 BigObj 通道新增槽（O_TMP 以下扩展；u384 槽布局定影不动）——
const O_DIGB: i32 = -1392; // BigObj 通道十进制数字数组（800B，低位在前——MAX_DIGITS_BIG）
const O_OUT: i32 = -1904; // BigObj 通道输出缓冲（512B；全域最长 ≈345B）
// D303：双候选暂存——near 在 O_N/O_J，另一侧（floor/ceil 中非 near 者）在此；
// 仅在 near 判定失败后才装入主槽重试（pick_d 同律同序）
const O_N2: i32 = -1912;
const O_J2: i32 = -1920;
const FLT_FRAME: i32 = 1920;

fn mem(r: R, d: i32) -> OpRm {
    OpRm::Mem(Mem::disp(r, d))
}
/// 基址＋偏移合成（BIG_LIMBS 等基址常量拼接——同一 Mem 形态，可读性别名）
fn mem2(r: R, d: i32) -> OpRm {
    OpRm::Mem(Mem::disp(r, d))
}
fn lcl(off: i32) -> OpRm {
    OpRm::Mem(Mem::disp(R::rbp, off))
}

/// 内联：bump 块分配（rdi=字节数 → rax=块基址；OOM → die；tag 供标签唯一）。
/// r12–r15/rbx 不碰（跨调用持活值安全）；rc=1 由调用方按对象布局自写。
/// D323：先验 `rdi ≤ HeapEnd−Bump`（剩余字节），再 16 对齐；对齐后的越界仍由
/// HeapEnd 比较兜住。这样 `rdi+15`/`Bump+size` 的 u64 回绕在源头被拦，
/// 且不改变常规路径的语义（合法请求的返回/失败与旧形逐字节同）。
fn bump_block(m: &mut Em, tag: &str) {
    m.mov_r_sym(R::rsi, DataSym::Bump);
    m.e.mov_r(R::rcx, mem(R::rsi, 0));
    m.mov_r_sym(R::r10, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rcx); // 剩余字节
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdi), R::r10);
    m.jcc(Cc::A, &format!("bp_oom{}", tag)); // rdi > 剩余 → 必 OOM
    m.e.lea_r_m(R::rax, Mem::disp(R::rdi, 15));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), -16);
    m.e.mov_r(R::rdx, R::rcx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rax);
    m.mov_r_sym(R::r10, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::r10);
    m.jcc(Cc::Be, &format!("bp_ok{}", tag));
    m.label(&format!("bp_oom{}", tag));
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_OOM));
    m.e.mov_r_imm32(R::rsi, MSG_OOM.len() as i32);
    emit_code(m, errcode::classify(MSG_OOM)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die");
    m.label(&format!("bp_ok{}", tag));
    m.e.mov_rm_r(mem(R::rsi, 0), R::rdx);
    m.e.mov_r(R::rax, R::rcx);
}

/// D107：发射「[ErrCode] ← 码描述符」——发射器集中装码（预研 §7.2：站点零改动，
/// 本函数＋两 helper＋四合成器入口＋emit_call/rt_sort_cmp 两直呼点＋Throw/
/// ThrowDiag 臂是全部装码 choke）。只碰 r10/r11——die 族不返回，站点处恒死。
pub(crate) fn emit_code(m: &mut Em, slug: &str) {
    m.mov_r_sym(R::r10, DataSym::ErrCode);
    m.mov_r_sym(R::r11, DataSym::CodeDesc(errcode::desc_index(slug)));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
}

/// 内联：静态串诊断死码（rt_die(Static(s))）——D107 装码在 setup 后、call 前
/// （全站点统一序：setup→装码→call，镜像 cgen.tsnow 同规则转录）
fn die_static(m: &mut Em, s: &'static str) {
    m.mov_r_sym(R::rdi, DataSym::Static(s));
    m.e.mov_r_imm32(R::rsi, s.len() as i32);
    emit_code(m, errcode::classify(s));
    m.call("rt_die");
}

/// 内联：静态前缀＋类型名诊断（「…得到 X」族——rt_die_typ 单点；tag 寄存器）
fn die_typ_static(m: &mut Em, s: &'static str, tag: R) {
    m.mov_r_sym(R::rdi, DataSym::Static(s));
    m.e.mov_r_imm32(R::rsi, s.len() as i32);
    m.e.mov_r(R::rdx, tag);
    emit_code(m, errcode::classify(s));
    m.call("rt_die_typ");
}

/// S5-1 取整契约（内联）：[base+off] → dst＝i64。Small 直取；BIG 经 rt_big_to_i64
/// 收窄——能收即受（与树/VM to_i64 同判：循环变量/乘方域内结果为 BigInt 表征）、
/// 越界 → big_msg；余者 → int_msg。site 须站点唯一；暂存全走 r11、最后一步才写
/// dst——双参调用（arg0 dst=rax / arg1 dst=rdx）互不践踏（r11 暂存版教训钉）。
fn s5_int_val(
    m: &mut Em,
    site: &str,
    dst: R,
    base: R,
    off: i32,
    big: &'static str,
    int: &'static str,
) {
    let ld = format!("{}_ld", site);
    let cv = format!("{}_cv", site);
    let ok = format!("{}_ok", site);
    m.e.mov_r(R::r11, mem(base, off));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r11), TAG_INT as i8);
    m.jcc(Cc::Eq, &ld);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r11), TAG_BIG as i8);
    m.jcc(Cc::Eq, &cv);
    die_static(m, int);
    m.label(&ld);
    m.e.mov_r(dst, mem(base, off + 8));
    m.jmp(&ok);
    m.label(&cv);
    m.e.mov_r(R::rdi, mem(base, off + 8));
    m.call("rt_big_to_i64");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    let bd = format!("{}_bd", site);
    m.jcc(Cc::Eq, &bd);
    die_static(m, big);
    m.label(&bd);
    m.e.mov_r(dst, R::r11);
    m.label(&ok);
}

/// 内联：Val 16B 整槽拷贝（src+s → dst+d 均为地址；借 rax）
fn copy_val(m: &mut Em, dst: R, d: i32, src: R, s: i32) {
    m.e.mov_r(R::rax, mem(src, s));
    m.e.mov_rm_r(mem(dst, d), R::rax);
    m.e.mov_r(R::rax, mem(src, s + 8));
    m.e.mov_rm_r(mem(dst, d + 8), R::rax);
}

/// 发射完整运行时。返回发射器（mod.rs 再发射 main 并统一 resolve）
pub fn emit() -> Em {
    let mut m = Em::new();
    emit_start(&mut m);
    emit_stk_init(&mut m);
    emit_write(&mut m);
    emit_nul_free(&mut m);
    emit_die(&mut m);
    emit_exit0(&mut m);
    emit_print_val(&mut m);
    emit_int_to_buf(&mut m);
    emit_print_int(&mut m);
    emit_str_new(&mut m);
    emit_memcpy(&mut m);
    emit_val_to_str(&mut m);
    emit_qesc_len(&mut m); // D339：repr 与 引 共用转义核
    emit_qesc_app(&mut m);
    emit_repr_len(&mut m);
    emit_repr_app(&mut m);
    emit_streq(&mut m);
    emit_strcmp(&mut m);
    emit_str_cat(&mut m);
    emit_str_grow(&mut m); // D202：自拼热延伸（FuseBin 同槽形加速通道）
    emit_cell_new(&mut m);
    emit_closure_new(&mut m);
    emit_die_deep(&mut m);
    emit_fn_to_str(&mut m);
    emit_call(&mut m);
    emit_flt_to_buf(&mut m);
    emit_print_flt(&mut m);
    emit_die_typ(&mut m);
    emit_die_pair(&mut m);
    emit_die_suf(&mut m);
    emit_die_ix(&mut m);
    emit_die_dkey(&mut m);
    emit_env_find(&mut m); // D179：envp 链查找（环境变量）
    emit_env_slot(&mut m); // D200：envp 链槽址（设/删环境变量写面）
    emit_die_envmiss(&mut m); // D179：缺名动态 die（码=键缺失）
    emit_try(&mut m);
    emit_throw(&mut m);
    emit_pow(&mut m);
    emit_big_from_i64(&mut m);
    emit_big_to_i64(&mut m);
    emit_big_norm(&mut m);
    emit_big_from_dec(&mut m);
    emit_big_neg(&mut m);
    emit_big_div_small(&mut m);
    emit_big_to_str(&mut m);
    emit_mag_add(&mut m);
    emit_mag_sub(&mut m);
    emit_mag_cmp(&mut m);
    emit_mag_mul(&mut m);
    emit_big_add(&mut m);
    emit_big_sub(&mut m);
    emit_big_cmp(&mut m);
    emit_big_mul(&mut m);
    emit_big_add_i64(&mut m);
    emit_big_to_f64(&mut m);
    emit_big_from_f64(&mut m);
    emit_cmp_i64_f64(&mut m);
    emit_cmp_big_f64(&mut m);
    emit_mag_divmod(&mut m);
    emit_big_divmod(&mut m);
    emit_big_shl(&mut m);
    emit_div_exact(&mut m);
    emit_pow_bin(&mut m);
    emit_big_bitlen(&mut m);
    emit_dec_f64(&mut m);
    emit_pow_b(&mut m);
    emit_pow_eb(&mut m);
    emit_powf_int(&mut m);
    emit_powf_neg(&mut m);
    emit_fmod(&mut m);
    emit_floordiv(&mut m);
    emit_die_seg(&mut m);
    emit_die_ae(&mut m);
    emit_cp_count(&mut m);
    emit_cp_step(&mut m);
    emit_utf8_ok(&mut m);
    emit_memfind(&mut m);
    emit_cp_count_n(&mut m);
    emit_isws(&mut m);
    emit_numscan(&mut m);
    emit_arr_new(&mut m);
    emit_arr_push(&mut m);
    emit_arr_pop(&mut m);
    emit_str_hash(&mut m);
    emit_dict_find(&mut m);
    emit_dict_put(&mut m);
    emit_dict_ins(&mut m);
    emit_dict_set(&mut m);
    emit_dict_new(&mut m);
    emit_index_get(&mut m);
    emit_index_set(&mut m);
    emit_iter_new(&mut m);
    emit_iter_next(&mut m);
    emit_builtin(&mut m);
    emit_deep_eq(&mut m);
    emit_round_te(&mut m);
    emit_fixed_place(&mut m);
    emit_fixed_flt(&mut m);
    emit_sort_cmp(&mut m);
    m
}

fn emit_start(m: &mut Em) {
    m.label("_start");
    // M4d：进程入口栈 [rsp]=argc、[rsp+8]=argv**——先于任何栈动捕获
    m.mov_r_sym(R::rax, DataSym::Argc);
    m.e.mov_r(R::rcx, mem(R::rsp, 0));
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    m.mov_r_sym(R::rax, DataSym::Argv);
    // lea 取址（mov 会取到 argv[0] 的值——字符指针，M4-18）
    m.e.lea_r_m(R::rcx, Mem::disp(R::rsp, 8));
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    // D179：envp＝argv NULL 终止符后的指针链（System V ABI 初始栈序
    // argc→argv[]→NULL→envp[]→NULL→auxv）——envp = argv 基址 + (argc+1)×8，
    // 零 syscall 捕获；环境变量/环境列 与 参数表 同源。无变址寻址（SIB 白名单
    // 外——M4-18），显式移位＋加法。
    m.mov_r_sym(R::rax, DataSym::Envp);
    // lea 取址（mov 会取到 argv[0] 的值——字符指针，M4-18；argv 数组基址＝rsp+8）
    m.e.lea_r_m(R::rcx, Mem::disp(R::rsp, 8)); // argv 数组基址
    m.e.mov_r(R::rdx, mem(R::rsp, 0)); // argc
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3); // argc×8
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 8); // 跳过 argv NULL
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    m.mov_r_sym(R::rax, DataSym::Bump);
    m.mov_r_sym(R::rcx, DataSym::HeapStart);
    m.e.alu_rm_r(AluOp::Add, mem(R::rax, 0), R::rcx);
    // M3：帧深=1（main）、当前帧信息=main（递归护栏与顶层名的同构基点）
    m.mov_r_sym(R::rax, DataSym::Depth);
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    m.mov_r_sym(R::rax, DataSym::CurInfo);
    m.mov_r_sym(R::rcx, DataSym::ProtoInfo(0));
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    // D212：rbp 清零（System V _start 惯例）——main 序言 push rbp 存 0，
    // die_hard 走链至此判零停（否则首帧 push 的是未定义残值，链走穿内存）
    m.e.alu_r_rm(AluOp::Xor, R::rbp, OpRm::Reg(R::rbp));
    // D385：切到运行时自管栈（见 rt_stk_init）——回到下一条指令时已在自管栈上；
    // mmap 失败则留在入口栈、按 D291 的 4 MiB 预算。必须在 argc/argv/envp 捕获
    // 之后：那三者读的是入口栈。
    m.e.mov_r(R::rdi, OpRm::Reg(R::rsp));
    m.call("rt_stk_init");
    m.call("main");
    m.call("rt_exit0");
}

/// D385：rt_stk_init(rdi＝入口 rsp)——运行时自管栈。入口栈的大小由内核按
/// RLIMIT_STACK 铺、归调用方管；编译器这类自身递归深的程序想要大栈，只能求调用方
/// `ulimit -s`——那是环境补丁（换入口、换机器就失效）。取经 Go
/// `runtime/debug.SetMaxStack`（"The initial setting is 1 GB on 64-bit systems"——栈
/// 上限是运行时自己的档位）与 Rust 线程（`Builder::stack_size`／`RUST_MIN_STACK`
/// ——栈大小显式给）：昙雪的栈同样归运行时——`_start` 起 `mmap` 一块自用栈
/// （MAP_NORESERVE：按触页实占）并切过去；预算与帧数上限是两个显式档位（环境变量
/// `TANSNOW_STACK`＝字节、`TANSNOW_DEPTH`＝帧），缺省保持既有语义（4 MiB／2000 帧）。
/// 与 D278 的 `TANSNOW_HEAP`（堆帽）同律：档位是运行时读的环境值，ELF 字节不随环境变。
/// · 夹取：栈 [256 KiB, 4 GiB]、帧 [256, 2^24]——越界取边界，不拒绝启动。
/// · 映射大小＝预算＋预留 4 MiB（承 D291：最大单帧≈2.1 MiB 与运行时 helper 的界下裕度）。
/// · mmap 失败（罕见：地址空间／句柄耗尽）→ 留在入口栈，预算退回 D291 的 4 MiB。
/// · 回程：返回地址写到新栈顶后 ret——调用方（_start）的下一条指令已在自管栈上。
/// 环境扫描只认「TANSNOW_STACK=」「TANSNOW_DEPTH=」两个前缀（8 字节整字比较＋
/// 4 字节／2 字节尾段），十进制解析逐字节（溢出回绕后由夹取兜底）。
/// 只碰 rax/rcx/rdx/rsi/rdi/r8/r9/r10/r11（_start 此刻无活值）。
fn emit_stk_init(m: &mut Em) {
    let [s_floor, s_dflt, s_cap] = STACK_INIT;
    let [d_floor, d_dflt, d_cap] = DEPTH_INIT;
    m.label("rt_stk_init");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 48);
    // 帧槽：-8 栈字节档位｜-16 帧数档位｜-24 新栈顶｜-32 入口 rsp
    m.e.mov_rm_r(mem(R::rbp, -32), R::rdi);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -8), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax);
    // —— 扫环境（[Envp] 是入口栈上的 char **；切栈后仍有效）——
    // 严格逐字节：内核把环境串铺在初始栈的最顶端，多字节装载会越过串尾——最靠上的
    // 串再往上可能就是未映射页（启动即段错误）。每读一字节都以前一字节非 NUL 为前提。
    m.mov_r_sym(R::rsi, DataSym::Envp);
    m.e.mov_r(R::rsi, mem(R::rsi, 0));
    m.label("stk_env");
    m.e.mov_r(R::rax, mem(R::rsi, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "stk_scanned");
    m.e.mov_r(R::rcx, OpRm::Reg(R::rax));
    for i in 0..8 {
        stk_byte(m, i, b"TANSNOW_"[i as usize]);
    }
    stk_byte_is(m, 8, b'D', "stk_try_depth");
    // 同一字节再比 'S'（TANSNOW_STACK）——不重读
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), b'S' as i8);
    m.jcc(Cc::Ne, "stk_next");
    for i in 0..5 {
        stk_byte(m, 9 + i, b"TACK="[i as usize]);
    }
    m.e.lea_r_m(R::r9, Mem::disp(R::rcx, 14));
    m.e.alu_r_rm(AluOp::Xor, R::rdi, OpRm::Reg(R::rdi));
    m.call("stk_num");
    m.e.test_rm_r(OpRm::Reg(R::rdi), R::rdi); // 空值／非数字＝未设（保持缺省）
    m.jcc(Cc::Eq, "stk_next");
    m.e.mov_rm_r(mem(R::rbp, -8), R::rdi);
    m.jmp("stk_next");
    m.label("stk_try_depth");
    for i in 0..5 {
        stk_byte(m, 9 + i, b"EPTH="[i as usize]);
    }
    m.e.lea_r_m(R::r9, Mem::disp(R::rcx, 14));
    m.e.alu_r_rm(AluOp::Xor, R::rdi, OpRm::Reg(R::rdi));
    m.call("stk_num");
    m.e.test_rm_r(OpRm::Reg(R::rdi), R::rdi);
    m.jcc(Cc::Eq, "stk_next");
    m.e.mov_rm_r(mem(R::rbp, -16), R::rdi);
    m.label("stk_next");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 8);
    m.jmp("stk_env");
    // —— stk_num：r9＝数字串，rdi＝累加器 → rdi（逐字节，遇非数字〔含串尾 NUL〕止）——
    m.label("stk_num");
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::r9, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), b'0' as i8);
    m.jcc(Cc::B, "stk_num_done");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), b'9' as i8);
    m.jcc(Cc::A, "stk_num_done");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), b'0' as i8);
    m.e.mov_r(R::r8, OpRm::Reg(R::rdi));
    m.e.shl_rm_imm8(OpRm::Reg(R::r8), 1); // ×2
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 3); // ×8
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r8);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.jmp("stk_num");
    m.label("stk_num_done");
    // 严格整串：非数字终止字节必须是 NUL（串尾）；"12abc" 等带非法后缀视为未设
    // （累加器清零→调用方保持缺省），不接受「数字前缀＋非法后缀」。
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "stk_num_ok");
    m.e.alu_r_rm(AluOp::Xor, R::rdi, OpRm::Reg(R::rdi));
    m.label("stk_num_ok");
    m.e.ret();
    // —— 帧数档位 → [DepthMax]（夹在 [256, 2^24]；未设＝2000）——
    m.label("stk_scanned");
    m.mov_r_sym(R::rax, DataSym::DepthMax);
    m.e.mov_r(R::rcx, mem(R::rbp, -16));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "stk_d1");
    m.e.mov_r_imm32(R::rcx, d_dflt as i32);
    m.label("stk_d1");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), d_floor as i32);
    m.jcc(Cc::Ae, "stk_d2");
    m.e.mov_r_imm32(R::rcx, d_floor as i32);
    m.label("stk_d2");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), d_cap as i32);
    m.jcc(Cc::Be, "stk_d3");
    m.e.mov_r_imm32(R::rcx, d_cap as i32);
    m.label("stk_d3");
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    // —— 栈字节档位（夹在 [256 KiB, 4 GiB]；未设＝4 MiB）——
    m.e.mov_r(R::rcx, mem(R::rbp, -8));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "stk_s1");
    m.e.mov_r_imm32(R::rcx, s_dflt as i32);
    m.label("stk_s1");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), s_floor as i32);
    m.jcc(Cc::Ae, "stk_s2");
    m.e.mov_r_imm32(R::rcx, s_floor as i32);
    m.label("stk_s2");
    m.e.mov_r_imm64(R::rdx, s_cap as u64);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Be, "stk_s3");
    m.e.mov_r(R::rcx, OpRm::Reg(R::rdx));
    m.label("stk_s3");
    m.e.mov_rm_r(mem(R::rbp, -8), R::rcx);
    // 映射大小＝预算＋预留，按页上取整
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rcx), (STACK_RESERVE + 0xFFF) as i32);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), !0xFFF);
    m.e.mov_r(R::rsi, OpRm::Reg(R::rcx)); // len（syscall 不动 rsi）
    // mmap(0, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0)
    m.e.mov_r_imm32(R::rdi, 0);
    m.e.mov_r_imm32(R::rdx, 3);
    m.e.mov_r_imm32(R::r10, 0x4022);
    m.e.mov_r_imm32(R::r8, -1);
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rax, 9);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "stk_os"); // 负值＝−errno → 回退
    // 新栈顶＝(基址＋大小) 对 16；界＝新栈顶 − 预算
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rsi);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), -16);
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.mov_r(R::rcx, mem(R::rbp, -8));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rcx);
    m.mov_r_sym(R::rcx, DataSym::StackLimit);
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    // 回程：返回地址落到新栈顶，ret 回到调用方的下一条指令
    m.e.mov_r(R::rdx, mem(R::rbp, 8));
    m.e.mov_r(R::rcx, mem(R::rbp, -24));
    m.e.mov_rm_r(mem(R::rcx, -8), R::rdx);
    m.e.lea_r_m(R::rsp, Mem::disp(R::rcx, -8));
    m.e.alu_r_rm(AluOp::Xor, R::rbp, OpRm::Reg(R::rbp));
    m.e.ret();
    // —— 回退：mmap 失败——留在入口栈，界＝入口 rsp − 4 MiB（D291 原样）——
    m.label("stk_os");
    m.mov_r_sym(R::rcx, DataSym::StackLimit);
    m.e.mov_r(R::rax, mem(R::rbp, -32));
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rax), s_dflt as i32);
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    m.e.mov_r(R::rsp, OpRm::Reg(R::rbp));
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_stk_init 的字节核对：rcx＝环境串，[rcx+off]≠want 即转 stk_next（不越串尾）
fn stk_byte(m: &mut Em, off: i32, want: u8) {
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rcx, off));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), want as i8);
    m.jcc(Cc::Ne, "stk_next");
}

/// 同上，但相等时转 `to`（键首字分派：'D'＝TANSNOW_DEPTH）
fn stk_byte_is(m: &mut Em, off: i32, want: u8, to: &str) {
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rcx, off));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), want as i8);
    m.jcc(Cc::Eq, to);
}

fn emit_write(m: &mut Em) {
    m.label("rt_write");
    // D091：写 syscall 可能短写、被信号中断或失败——循环到写完；
    // 任何不可恢复错误经诊断尾 exit(127)，绝不把“输出失败”当成功返回。
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "rw_dn");
    m.label("rw_lp");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Gt, "rw_ok");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -4); // EINTR
    m.jcc(Cc::Eq, "rw_lp");
    m.jmp("rw_fail");
    m.label("rw_ok");
    m.e.alu_r_rm(AluOp::Add, R::rsi, R::rax);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::rax);
    m.jcc(Cc::Ne, "rw_lp");
    m.label("rw_dn");
    m.e.ret();
    m.label("rw_fail");
    // D260-1a：诊断尾——errno 一次性裸写（不进写环：裸 syscall 自身失败
    // 不查不重试，径落 exit——杜绝「诊断写再失败→递归 rw_fail」；D259-6 会话
    // 曾因本路径静默 127 误诊半天的教训落为显式文案）。
    m.e.mov_r(R::r10, R::rax); // errno（负值）——syscall 只踩 rax/rcx/r11，r10 恒存
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_r_imm32(R::rdi, 2);
    m.mov_r_sym(R::rsi, DataSym::Static(RW_ERR_PRE));
    m.e.mov_r_imm32(R::rdx, RW_ERR_PRE.len() as i32);
    m.e.syscall();
    m.e.mov_r(R::rdi, R::r10); // errno
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32));
    m.call("rt_int_to_buf"); // rax=len（纯寄存器零调用——r10 保持）
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32));
    m.e.alu_r_rm(AluOp::Sub, R::rsi, R::rax);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_r_imm32(R::rdi, 2);
    m.e.syscall();
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_r_imm32(R::rdi, 2);
    m.mov_r_sym(R::rsi, DataSym::Static(RW_ERR_SUF));
    m.e.mov_r_imm32(R::rdx, RW_ERR_SUF.len() as i32);
    m.e.syscall();
    m.e.mov_r_imm32(R::rdi, 127);
    m.e.mov_r_imm32(R::rax, 60); // exit
    m.e.syscall();
}

/// rt_nul_free(rdi=bytes, rsi=len) → rax=1 无 NUL / 0 含 NUL。
/// 只 clobber rax/rdx/r10/r11——四个 open 点调用时 r12–r15 仍持 fd/名字/内容。
fn emit_nul_free(m: &mut Em) {
    m.label("rt_nul_free");
    m.e.mov_r(R::r10, R::rdi);
    m.e.mov_r(R::r11, R::rsi);
    m.label("nf_lp");
    m.e.test_rm_r(OpRm::Reg(R::r11), R::r11);
    m.jcc(Cc::Eq, "nf_ok");
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::r10, 0));
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "nf_bad");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 1);
    m.jmp("nf_lp");
    m.label("nf_ok");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
    m.label("nf_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.ret();
}

fn emit_die(m: &mut Em) {
    m.label("rt_die");
    // —— M4c 尝试栈先查（§六之八：全部 die 变体经此单点）：非空 → 存消息、
    //    恢复五元组、弹记录、跳接住块（push rcx; ret＝jmp reg——零新编码）——
    m.mov_r_sym(R::r10, DataSym::TrySp);
    m.e.mov_r(R::r11, mem(R::r10, 0));
    m.e.test_rm_r(OpRm::Reg(R::r11), R::r11);
    m.jcc(Cc::Eq, "die_hard");
    // 前缀剥离：内部诊断皆以「原生运行时：」起（18B）；错： 的 fmt_top 消息本就
    // 裸——不匹配或过短按裸存（ErrLoad 绑定 == VM d.msg 逐字）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rsi), PREFIX.len() as i8);
    m.jcc(Cc::Be, "dt_bare");
    m.mov_r_sym(R::rcx, DataSym::Static(PREFIX));
    m.e.mov_r(R::rax, mem(R::rdi, 0));
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::rcx, 0));
    m.jcc(Cc::Ne, "dt_bare");
    m.e.mov_r(R::rax, mem(R::rdi, 8));
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::rcx, 8));
    m.jcc(Cc::Ne, "dt_bare");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 16));
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rcx, 16));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Ne, "dt_bare");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 17));
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rcx, 17));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Ne, "dt_bare");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), PREFIX.len() as i8); // 剥前缀
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), PREFIX.len() as i8);
    m.label("dt_bare");
    m.mov_r_sym(R::r10, DataSym::ErrPtr);
    m.e.mov_rm_r(mem(R::r10, 0), R::rdi); // pending_err ← rdi/rsi（rt_die 既有约定）
    m.mov_r_sym(R::r10, DataSym::ErrLen);
    m.e.mov_rm_r(mem(R::r10, 0), R::rsi);
    m.mov_r_sym(R::r10, DataSym::TrySp);
    m.e.mov_r(R::r11, mem(R::r10, 0));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), TRY_REC as i8); // 弹记录
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.mov_r_sym(R::rax, DataSym::TryBuf);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11); // 记录基
    m.e.mov_r(R::rsp, mem(R::rax, 0));
    m.e.mov_r(R::rbp, mem(R::rax, 8));
    m.e.mov_r(R::rcx, mem(R::rax, 16)); // catch_addr
    m.mov_r_sym(R::r10, DataSym::Depth); // 护栏计数随记录恢复（否则跨帧接住后泄漏）
    m.e.mov_r(R::r11, mem(R::rax, 24));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.mov_r_sym(R::r10, DataSym::CurInfo);
    m.e.mov_r(R::r11, mem(R::rax, 32));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.e.push_r(R::rcx);
    m.e.ret();
    m.label("die_hard");
    m.e.mov_r(R::rdx, R::rsi);
    m.e.mov_r(R::rsi, R::rdi);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    // —— D064 行号尾：msg → 「（第 」→ 十进制 → 「 行）」→ 换行 → exit 127 ——
    // 只在硬死路径追加（接住路径已在 dt_bare 存裸消息——ErrLoad 与 VM d.msg 逐字）。
    // 数字走 rt_int_to_buf：栈上 32B 草稿（die_hard 不返回），幅值向下写、rax=len。
    m.mov_r_sym(R::rsi, DataSym::Static(S_LINE_PRE));
    m.e.mov_r_imm32(R::rdx, S_LINE_PRE.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.mov_r_sym(R::r11, DataSym::CurLine);
    m.e.mov_r(R::rdi, mem(R::r11, 0));
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32)); // 排他尾
    m.call("rt_int_to_buf");
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32));
    m.e.alu_r_rm(AluOp::Sub, R::rsi, OpRm::Reg(R::rax)); // 起点 = 尾 − len
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.mov_r_sym(R::rsi, DataSym::Static(S_LINE_SUF));
    m.e.mov_r_imm32(R::rdx, S_LINE_SUF.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    // D212：调用栈块（内→外——D208 三端同文；rbp 链回溯＋锚表查行）
    emit_die_trace(m);
    m.mov_r_sym(R::rsi, DataSym::Nl);
    m.e.mov_r_imm32(R::rdi, 2);
    m.e.mov_r_imm32(R::rdx, 1);
    m.call("rt_write");
    m.e.mov_r_imm32(R::rdi, 127);
    m.e.mov_r_imm32(R::rax, 60);
    m.e.syscall();
}

// ==================== D212：die_hard 调用栈块（rbp 链＋锚表） ====================

/// 走链分类法（本弧立法——调用全经 rt_call 的 interleaved 帧形所迫；排障后
/// 升级**精确站点**：域界启发 [r+8]∈rt_call 曾把「被 rt_call 调入的 helper
/// 帧」误判成昙雪帧——p2 重复帧实证裁汰）：
/// **die 帧返回址 == rc_dispatch_ret（rt_call 派发 call 之后一址）⟺ 昙雪帧**
/// ——跳过自身往下一层；否则 helper die（die 帧自 (CurInfo, CurLine) 既有槽
/// 取——walk 首 proto 命中＝die 帧同 proto 时跳记一次）。walk 帧＝[r+8] 落
/// 某 proto 域内者记（语义调用方——查表得名/行）；落 rt_call/_start 域者自然
/// 跳过。
/// 守卫：nxt≠0 且 nxt>prev（调用方帧恒高位——链残断即停走照印）。
/// 缓冲：栈上 16×32B（name_ptr/name_len/line/info）——单遍走链计数＋存前
/// 16 帧；印帧≤16，共 N>16 时补「…（共 N 帧）」（D208 render 词汇逐字）。
fn emit_die_trace(m: &mut Em) {
    // r12 = 走链基＝die 帧的 rbp（rt_die/die_hard 未设帧——先存后立帧）
    m.e.mov_r(R::r12, OpRm::Reg(R::rbp));
    // —— 分类（精确站点）：[r12+8] == rc_dispatch_ret ？ ——
    //（昙雪帧恰由 rt_call 派发 call 调入——返回址恒为该 call 之后一址；
    // helper 被 rt_call 调入者（die_typ 族——rt_builtin 内转）返回址在域内
    // 他处；helper 不设帧者（叶子 die）rbp 即调用方帧——两形皆 helper die）
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.mov_r_sym(R::rcx, DataSym::TraceMeta);
    m.e.mov_r(R::rdx, mem(R::rcx, 0)); // rc_dispatch_ret
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Ne, "tr_helper");
    m.e.mov_r(R::r12, mem(R::r12, 0)); // 昙雪帧——跳过自身
    m.e.alu_r_rm(AluOp::Xor, R::r15, OpRm::Reg(R::r15)); // skip_first = 0
    m.jmp("tr_walk");
    m.label("tr_helper");
    m.e.mov_r_imm32(R::r15, 1); // helper die——walk 首命中＝die 帧同 proto，跳记
    m.label("tr_walk");
    // —— 帧＋缓冲（16×32B）＋整数草稿（32B）——
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 544);
    m.e.lea_r_m(R::r13, Mem::disp(R::rbp, -544)); // 帧缓冲头
    m.e.alu_r_rm(AluOp::Xor, R::r14, OpRm::Reg(R::r14)); // count = 0
    m.e.alu_r_rm(AluOp::Xor, R::rbx, OpRm::Reg(R::rbx)); // prev = 0
    m.label("tr_lp");
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Eq, "tr_done");
    m.e.test_rm_r(OpRm::Reg(R::rbx), R::rbx);
    m.jcc(Cc::Eq, "tr_gd");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r12), R::rbx);
    m.jcc(Cc::Be, "tr_done"); // nxt <= prev——链残断即停（守卫）
    m.label("tr_gd");
    m.e.mov_r(R::rbx, OpRm::Reg(R::r12)); // prev = cur
    m.e.mov_r(R::rax, mem(R::r12, 8)); // ret
    // —— proto 线性扫（TraceMeta+16 = nprotos；ProtoInfo0 起步长 INF_SIZE） ——
    m.mov_r_sym(R::rcx, DataSym::TraceMeta);
    m.e.mov_r(R::rdx, mem(R::rcx, 8)); // nprotos
    m.mov_r_sym(R::rcx, DataSym::ProtoInfo(0));
    m.e.alu_r_rm(AluOp::Xor, R::rsi, OpRm::Reg(R::rsi)); // i = 0
    m.label("tr_scan");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rsi), R::rdx);
    m.jcc(Cc::Ae, "tr_nofound");
    m.e.mov_r(R::rdi, mem(R::rcx, INF_ENTRY));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdi);
    m.jcc(Cc::B, "tr_scan_next");
    m.e.mov_r(R::rdi, mem(R::rcx, INF_CODE_END));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdi);
    m.jcc(Cc::B, "tr_found");
    m.label("tr_scan_next");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rcx), INF_SIZE as i32);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.jmp("tr_scan");
    m.label("tr_nofound");
    m.jmp("tr_adv");
    m.label("tr_found");
    // skip_first（helper die 的首命中＝die 帧同 proto——只跳一次）
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Eq, "tr_store");
    m.e.alu_r_rm(AluOp::Xor, R::r15, OpRm::Reg(R::r15));
    m.jmp("tr_adv");
    m.label("tr_store");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 1); // count++
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r14), 16);
    m.jcc(Cc::A, "tr_adv"); // >16 不入缓冲（计数照走）
    // 记录：name_ptr/name_len/line/info（32B）
    m.e.mov_r(R::rdi, mem(R::rcx, INF_NAME_PTR));
    m.e.mov_rm_r(mem(R::r13, 0), R::rdi);
    m.e.mov_r(R::rdi, mem(R::rcx, INF_NAME_LEN));
    m.e.mov_rm_r(mem(R::r13, 8), R::rdi);
    // 锚查行：rel = ret − entry；(u32 off, u32 行) 线性扫取 ≤rel 末项
    //（首项兜底——ret 先于首锚只在 prologue 域，防御面）；无锚 proto → 行 0
    m.e.mov_r(R::rdi, mem(R::rcx, INF_ENTRY));
    m.e.alu_r_rm(AluOp::Sub, R::rax, OpRm::Reg(R::rdi)); // rel
    m.e.mov_r(R::r8, mem(R::rcx, INF_ANCH_PTR));
    m.e.mov_r(R::r9, mem(R::rcx, INF_ANCH_CNT));
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11)); // 兜底行 = 0
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "tr_al_done");
    m.e.mov_r32_rm32(R::r11, mem(R::r8, 4)); // 首 line（清高 32——D196 同语汇）
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.label("tr_al");
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "tr_al_done");
    m.e.mov_r32_rm32(R::rdi, mem(R::r8, 0)); // off（零扩展）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdi), R::rax);
    m.jcc(Cc::A, "tr_al_done"); // off > rel——上一项即所求
    m.e.mov_r32_rm32(R::r11, mem(R::r8, 4));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.jmp("tr_al");
    m.label("tr_al_done");
    m.e.mov_rm_r(mem(R::r13, 16), R::r11); // line
    m.e.mov_rm_r(mem(R::r13, 24), R::rcx); // info*（帧名兜底 主/匿名 判据）
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r13), 32);
    m.label("tr_adv");
    m.e.mov_r(R::r12, mem(R::r12, 0)); // nxt
    m.jmp("tr_lp");
    m.label("tr_done");
    // —— 印：头 ＋ die 帧（CurInfo 名＋CurLine） ——
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_HEAD));
    m.e.mov_r_imm32(R::rdx, TRACE_HEAD.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_PRE));
    m.e.mov_r_imm32(R::rdx, TRACE_PRE.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.mov_r_sym(R::rcx, DataSym::CurInfo);
    m.e.mov_r(R::rcx, mem(R::rcx, 0)); // info*
    m.e.mov_r(R::rsi, mem(R::rcx, INF_NAME_PTR));
    m.e.mov_r(R::rdx, mem(R::rcx, INF_NAME_LEN));
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Ne, "tr_nm1");
    // len==0 → info==ProtoInfo0 地址 ? 主 : 匿名
    m.mov_r_sym(R::rdx, DataSym::ProtoInfo(0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_NAME_MAIN));
    m.e.mov_r_imm32(R::rdx, TRACE_NAME_MAIN.len() as i32);
    m.jcc(Cc::Eq, "tr_nm1");
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_NAME_ANON));
    m.e.mov_r_imm32(R::rdx, TRACE_NAME_ANON.len() as i32);
    m.label("tr_nm1");
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    tr_mid_line(m);
    m.mov_r_sym(R::r11, DataSym::CurLine);
    m.e.mov_r(R::rdi, mem(R::r11, 0));
    tr_num(m);
    tr_suf(m);
    // —— 印：缓冲帧（≤16，32B 记录） ——
    m.e.lea_r_m(R::r13, Mem::disp(R::rbp, -544)); // 游标复位
    m.e.alu_r_rm(AluOp::Xor, R::r15, OpRm::Reg(R::r15)); // 印计数 = 0
    m.label("tr_pp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r15), R::r14);
    m.jcc(Cc::Ae, "tr_pd");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r15), 15); // 印帧 cap：16 含 die 帧
    //（render 的 i==16 省略行——die 帧已先行印出，walk 帧至多 15——差一实锤）
    m.jcc(Cc::Ae, "tr_pd");
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_PRE));
    m.e.mov_r_imm32(R::rdx, TRACE_PRE.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.e.mov_r(R::rsi, mem(R::r13, 0)); // name_ptr
    m.e.mov_r(R::rdx, mem(R::r13, 8)); // name_len
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Ne, "tr_nm2");
    // len==0 → info==ProtoInfo0 地址 ? 主 : 匿名
    m.mov_r_sym(R::rcx, DataSym::ProtoInfo(0));
    m.e.mov_r(R::rdi, mem(R::r13, 24)); // info*
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdi), R::rcx);
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_NAME_MAIN));
    m.e.mov_r_imm32(R::rdx, TRACE_NAME_MAIN.len() as i32);
    m.jcc(Cc::Eq, "tr_nm2");
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_NAME_ANON));
    m.e.mov_r_imm32(R::rdx, TRACE_NAME_ANON.len() as i32);
    m.label("tr_nm2");
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    tr_mid_line(m);
    m.e.mov_r(R::rdi, mem(R::r13, 16)); // line
    tr_num(m);
    tr_suf(m);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r13), 32);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("tr_pp");
    m.label("tr_pd");
    // —— 省略行（总数 = walk 数 + die 帧；>16 印「…（共 N 帧）」——D208 词汇） ——
    m.e.lea_r_m(R::rax, Mem::disp(R::r14, 1));
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 16);
    m.jcc(Cc::Be, "tr_tail");
    m.e.mov_r(R::rbx, OpRm::Reg(R::rax)); // 总数暂存 rbx（prev 走链已毕——空闲；
    // rt_write 返回写出字节数覆写 rax——首跑「共 13 帧」＝前缀字节数实锤）
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_OMIT_PRE));
    m.e.mov_r_imm32(R::rdx, TRACE_OMIT_PRE.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.e.mov_r(R::rdi, OpRm::Reg(R::rbx));
    tr_num(m);
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_OMIT_SUF));
    m.e.mov_r_imm32(R::rdx, TRACE_OMIT_SUF.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.label("tr_tail");
    m.e.mov_r(R::rsp, OpRm::Reg(R::rbp));
    m.e.pop_r(R::rbp);
}

/// 「 第 」片段（die 帧与缓冲帧共用——逐字同 emission 序）
fn tr_mid_line(m: &mut Em) {
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_MID));
    m.e.mov_r_imm32(R::rdx, TRACE_MID.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
}

/// 十进制数（草稿 rsp..rsp+32 排他尾——D064 行号尾同形惯例）
fn tr_num(m: &mut Em) {
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32));
    m.call("rt_int_to_buf");
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32));
    m.e.alu_r_rm(AluOp::Sub, R::rsi, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
}

/// 「 行」片段
fn tr_suf(m: &mut Em) {
    m.mov_r_sym(R::rsi, DataSym::Static(TRACE_SUF));
    m.e.mov_r_imm32(R::rdx, TRACE_SUF.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
}

// ==================== M4c：尝试/接住（rt_try 体系——§六之八） ====================

/// rt_try_push(rdi=catch_addr)：压五元组 {rsp, rbp, catch, depth, curinfo}
/// （叶子——只碰 caller-saved 与 r10/r11 草稿）
fn emit_try(m: &mut Em) {
    m.label("rt_try_push");
    m.mov_r_sym(R::r10, DataSym::TrySp);
    m.e.mov_r(R::r11, mem(R::r10, 0));
    m.e.mov_r_imm64(R::rax, TRY_CAP * TRY_REC as u64);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::rax);
    m.jcc(Cc::B, "tp_ok");
    die_static(m, MSG_TRYSO);
    m.label("tp_ok");
    m.mov_r_sym(R::rax, DataSym::TryBuf);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11); // 记录基
                                                         // rsp 补偿 +8：本函数内 rsp＝调用点−8（返址槽）——接住块续在调用方帧，
                                                         // 须恢复调用点 rsp（否则尾声 ret 弹错位——M4c 首跑实证）
    m.e.lea_r_m(R::rcx, Mem::disp(R::rsp, 8));
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    m.e.mov_rm_r(mem(R::rax, 8), R::rbp);
    m.e.mov_rm_r(mem(R::rax, 16), R::rdi); // catch_addr
    m.mov_r_sym(R::rcx, DataSym::Depth);
    m.e.mov_r(R::rcx, mem(R::rcx, 0));
    m.e.mov_rm_r(mem(R::rax, 24), R::rcx);
    m.mov_r_sym(R::rcx, DataSym::CurInfo);
    m.e.mov_r(R::rcx, mem(R::rcx, 0));
    m.e.mov_rm_r(mem(R::rax, 32), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), TRY_REC as i8);
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.e.ret();
    // rt_try_pop：弹（不判空——TryPop 只随 TryPush 成对发射）
    m.label("rt_try_pop");
    m.mov_r_sym(R::r10, DataSym::TrySp);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::r10, 0), TRY_REC as i8);
    m.e.ret();
}

/// rt_throw(rdi=Val*)：STR 原样、余类 fmt_top（rt_val_to_str）→ 尾走 rt_die
/// （接住则跳 catch、未接住则直死——均不返回）
fn emit_throw(m: &mut Em) {
    m.label("rt_throw");
    m.e.mov_r(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "th_str");
    m.call("rt_val_to_str"); // 非 Str：现转 → StrObj*
    m.e.mov_r(R::rsi, mem(R::rax, 8)); // len
    m.e.lea_r_m(R::rdi, Mem::disp(R::rax, 16)); // bytes
    m.jmp("th_try");
    m.label("th_str");
    m.e.mov_r(R::rax, mem(R::rdi, 8)); // StrObj*
    m.e.mov_r(R::rsi, mem(R::rax, 8)); // len
    m.e.lea_r_m(R::rdi, Mem::disp(R::rax, 16)); // bytes
    m.label("th_try");
    // —— M5-3：错： 原样入错对象（VM d.msg 同形）——try 分支自持（无剥离）；
    //    未接走 → jmp rt_die（try 空直落 die_hard，剥离臂不触及用户串）——
    m.mov_r_sym(R::r10, DataSym::TrySp);
    m.e.mov_r(R::r11, mem(R::r10, 0));
    m.e.test_rm_r(OpRm::Reg(R::r11), R::r11);
    m.jcc(Cc::Eq, "rt_die");
    m.mov_r_sym(R::r10, DataSym::ErrPtr);
    m.e.mov_rm_r(mem(R::r10, 0), R::rdi);
    m.mov_r_sym(R::r10, DataSym::ErrLen);
    m.e.mov_rm_r(mem(R::r10, 0), R::rsi);
    m.mov_r_sym(R::r10, DataSym::TrySp);
    m.e.mov_r(R::r11, mem(R::r10, 0));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), TRY_REC as i8);
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.mov_r_sym(R::rax, DataSym::TryBuf);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11);
    m.e.mov_r(R::rsp, mem(R::rax, 0));
    m.e.mov_r(R::rbp, mem(R::rax, 8));
    m.e.mov_r(R::rcx, mem(R::rax, 16));
    m.mov_r_sym(R::r10, DataSym::Depth);
    m.e.mov_r(R::r11, mem(R::rax, 24));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.mov_r_sym(R::r10, DataSym::CurInfo);
    m.e.mov_r(R::r11, mem(R::rax, 32));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.e.push_r(R::rcx);
    m.e.ret();
}

fn emit_exit0(m: &mut Em) {
    m.label("rt_exit0");
    m.e.mov_r_imm32(R::rdi, 0);
    m.e.mov_r_imm32(R::rax, 60);
    m.e.syscall();
}

/// rt_print_val(rdi=Val*)
fn emit_print_val(m: &mut Em) {
    m.label("rt_print_val");
    m.e.mov_r(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Ne, "pv_not_int");
    m.e.mov_r(R::rdi, mem(R::rdi, 8));
    m.call("rt_print_int");
    m.jmp("pv_nl");
    m.label("pv_not_int");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 2);
    m.jcc(Cc::Ne, "pv_not_flt");
    m.e.mov_r(R::rdi, mem(R::rdi, 8));
    m.call("rt_print_flt");
    m.jmp("pv_nl");
    m.label("pv_not_flt");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 3);
    m.jcc(Cc::Ne, "pv_not_str");
    m.e.mov_r(R::rsi, mem(R::rdi, 8));
    m.e.mov_r(R::rdx, mem(R::rsi, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsi, 16));
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_write");
    m.jmp("pv_nl");
    m.label("pv_not_str");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 4);
    m.jcc(Cc::Ne, "pv_not_bool");
    m.e.mov_r(R::rdx, mem(R::rdi, 8));
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.mov_r_sym(R::rsi, DataSym::Static(S_TRUE));
    m.e.mov_r_imm32(R::rdi, 1);
    m.e.mov_r_imm32(R::rdx, S_TRUE.len() as i32);
    m.jcc(Cc::Ne, "pv_bool_go");
    m.mov_r_sym(R::rsi, DataSym::Static(S_FALSE));
    m.e.mov_r_imm32(R::rdx, S_FALSE.len() as i32);
    m.label("pv_bool_go");
    m.call("rt_write");
    m.jmp("pv_nl");
    // 空（M3，D037 无结果之打印）
    m.label("pv_not_bool");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Ne, "pv_not_null");
    m.mov_r_sym(R::rsi, DataSym::Static(S_NULL));
    m.e.mov_r_imm32(R::rdi, 1);
    m.e.mov_r_imm32(R::rdx, S_NULL.len() as i32);
    m.call("rt_write");
    m.jmp("pv_nl");
    // 函数（M3）：〈函数 名〉 / 〈函数〉；容器（M4a）：经 rt_val_to_str（D034 打印形）
    m.label("pv_not_null");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FN as i8);
    m.jcc(Cc::Eq, "pv_fn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "pv_repr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "pv_repr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "pv_repr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BUILTIN as i8);
    m.jcc(Cc::Eq, "pv_builtin");
    m.label("pv_die");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_TYPE.len() as i32);
    emit_code(m, errcode::classify(MSG_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die");
    m.label("pv_fn");
    m.e.mov_r(R::rdi, mem(R::rdi, 8)); // ClosureObj*
    m.call("rt_fn_to_str");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdx, mem(R::rsi, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsi, 16));
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_write");
    m.jmp("pv_nl");
    // 容器打印形（fmt_top 逐字符对齐——rt_val_to_str 已含嵌套引号规则；rdi 未被分派改写）
    m.label("pv_repr");
    m.call("rt_val_to_str");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdx, mem(R::rsi, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsi, 16));
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_write");
    m.jmp("pv_nl");
    m.label("pv_builtin");
    m.mov_r_sym(R::rsi, DataSym::Static(S_BUILTIN));
    m.e.mov_r_imm32(R::rdi, 1);
    m.e.mov_r_imm32(R::rdx, S_BUILTIN.len() as i32);
    m.call("rt_write");
    m.label("pv_nl");
    m.mov_r_sym(R::rsi, DataSym::Nl);
    m.e.mov_r_imm32(R::rdi, 1);
    m.e.mov_r_imm32(R::rdx, 1);
    m.call("rt_write");
    m.e.ret();
}

/// rt_int_to_buf(rdi=i64, rsi=buf) → rax=len：无符号幅值 + 负号，向下写字节
/// （纯寄存器、零调用——无帧无对齐负担；clobber rax/rcx/rdx/rsi/rdi/r8/r9）
fn emit_int_to_buf(m: &mut Em) {
    m.label("rt_int_to_buf");
    m.e.mov_r(R::rcx, R::rsi); // cursor = buf（排他尾）
    m.e.mov_r(R::rax, R::rdi);
    m.e.mov_r(R::r8, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::r8), 63); // 符号检测（负数 → 非零）
    m.jcc(Cc::Eq, "ib_pos");
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.label("ib_pos");
    m.e.mov_r_imm32(R::r9, 10);
    m.label("ib_loop");
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rdx), R::rdx);
    m.e.div_rm(OpRm::Reg(R::r9));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), b'0' as i8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_rm8_r8(mem(R::rcx, 0), R::rdx);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "ib_loop");
    m.e.test_rm_r(OpRm::Reg(R::r8), R::r8);
    m.jcc(Cc::Eq, "ib_nosign");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_r_imm32(R::rax, b'-' as i32);
    m.e.mov_rm8_r8(mem(R::rcx, 0), R::rax);
    m.label("ib_nosign");
    m.e.mov_r(R::rax, R::rsi);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rcx); // len = buf − 首位
    m.e.ret();
}

/// rt_print_int(rdi=i64)：rt_int_to_buf + write（M1 起的对外形态不变）
fn emit_print_int(m: &mut Em) {
    m.label("rt_print_int");
    m.e.push_r(R::rbp); // [rsp] 寻址需 SIB（白名单禁）——统一 rbp 帧式
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 48); // 48：16 对齐 + 32B 缓冲
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -9)); // 排他尾（向下写，最多 21 字节）
    m.call("rt_int_to_buf");
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -9));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::rax); // 起点 = 尾 − len
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_write");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 48);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_str_new(rdi=len) → rax=bytes 指针
fn emit_str_new(m: &mut Em) {
    m.label("rt_str_new");
    // D323：与 bump_block 同式先验剩余字节；`rdi+31` 的回绕在 lea 前被拦。
    m.mov_r_sym(R::rsi, DataSym::Bump);
    m.e.mov_r(R::rcx, mem(R::rsi, 0));
    m.mov_r_sym(R::r10, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rcx);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdi), R::r10);
    m.jcc(Cc::A, "sn_oom");
    m.e.lea_r_m(R::rax, Mem::disp(R::rdi, 31));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), -16);
    m.e.mov_r(R::rdx, R::rcx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rax);
    m.mov_r_sym(R::r10, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::r10);
    m.jcc(Cc::Be, "sn_ok");
    m.label("sn_oom");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_OOM));
    m.e.mov_r_imm32(R::rsi, MSG_OOM.len() as i32);
    emit_code(m, errcode::classify(MSG_OOM)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die");
    m.label("sn_ok");
    m.e.mov_rm_r(mem(R::rsi, 0), R::rdx);
    m.e.mov_r_imm32(R::r10, 1);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r10);
    m.e.mov_rm_r(mem(R::rcx, 8), R::rdi);
    m.e.lea_r_m(R::rax, Mem::disp(R::rcx, 16));
    m.e.ret();
}

fn emit_memcpy(m: &mut Em) {
    m.label("rt_memcpy");
    m.label("mc_loop");
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "mc_done");
    m.e.mov_r8_rm8(R::rax, mem(R::rsi, 0));
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1);
    m.jmp("mc_loop");
    m.label("mc_done");
    m.e.ret();
}

/// rt_val_to_str(rdi=Val*) → rax=StrObj*（模板槽 stringify：str 透传、余者现转）
/// rt_val_to_str(rdi=Val*) → rax=StrObj*（D034 打印形单一事实源：顶层文字裸打）：
/// 两段法——rt_repr_len 定长 → rt_str_new → rt_repr_app 落字节（bump 无回收，先量后写）
fn emit_val_to_str(m: &mut Em) {
    m.label("rt_val_to_str");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // Val*
    m.e.alu_r_rm(AluOp::Xor, R::rsi, OpRm::Reg(R::rsi)); // nested = 0
    m.call("rt_repr_len");
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_str_new");
    m.e.mov_r(R::r13, R::rax); // bytes
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.call("rt_repr_app");
    m.e.mov_r(R::rdx, R::rax);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r13); // len = 尾 − 头
    m.e.mov_rm_r(mem(R::r13, -8), R::rdx);
    m.e.mov_r(R::rax, R::r13);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 16);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// D339：rt_qesc_len(rdi=StrObj*) → rax=转义后字节长（不含引号）。
/// 五转义（\n \t \r " \）各 1→2 字节，其余照原样——与 `引`／容器 repr 同一判据。
fn emit_qesc_len(m: &mut Em) {
    m.label("rt_qesc_len");
    m.e.mov_r(R::rsi, mem(R::rdi, 8)); // len
    m.e.lea_r_m(R::rcx, Mem::disp(R::rdi, 16)); // 源游标
    m.e.mov_r(R::r10, R::rcx);
    m.e.alu_r_rm(AluOp::Add, R::r10, R::rsi); // 源尾
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx)); // 额外字节数
    m.label("ql_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r10);
    m.jcc(Cc::Ae, "ql_ret");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // 8A 不零扩展（字节形仅 al/cl/dl/bl）
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0A);
    m.jcc(Cc::Eq, "ql_x");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x09);
    m.jcc(Cc::Eq, "ql_x");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0D);
    m.jcc(Cc::Eq, "ql_x");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x22);
    m.jcc(Cc::Eq, "ql_x");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x5C);
    m.jcc(Cc::Ne, "ql_n");
    m.label("ql_x");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1);
    m.label("ql_n");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ql_lp");
    m.label("ql_ret");
    m.e.mov_r(R::rax, R::rsi);
    m.e.alu_r_rm(AluOp::Add, R::rax, R::rdx);
    m.e.ret();
}

/// D339：rt_qesc_app(rdi=StrObj*, rsi=cursor) → rax=新 cursor（不含引号）。
fn emit_qesc_app(m: &mut Em) {
    m.label("rt_qesc_app");
    m.e.mov_r(R::r10, mem(R::rdi, 8)); // len
    m.e.lea_r_m(R::r11, Mem::disp(R::rdi, 16)); // 源游标
    m.e.alu_r_rm(AluOp::Add, R::r10, R::r11); // 源尾
    m.e.mov_r(R::r9, R::rsi); // 目标游标
    m.label("qa_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r10);
    m.jcc(Cc::Ae, "qa_ret");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // 8A 不零扩展
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0A);
    m.jcc(Cc::Eq, "qa_n");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x09);
    m.jcc(Cc::Eq, "qa_t");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0D);
    m.jcc(Cc::Eq, "qa_r");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x22);
    m.jcc(Cc::Eq, "qa_s");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x5C);
    m.jcc(Cc::Eq, "qa_s");
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rax); // 普通字节
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("qa_lp");
    m.label("qa_n");
    m.e.mov_r_imm32(R::rdx, b'n' as i32);
    m.jmp("qa_w");
    m.label("qa_t");
    m.e.mov_r_imm32(R::rdx, b't' as i32);
    m.jmp("qa_w");
    m.label("qa_r");
    m.e.mov_r_imm32(R::rdx, b'r' as i32);
    m.jmp("qa_w");
    m.label("qa_s");
    m.e.mov_r(R::rdx, R::rax); // " 与 \ 原样保留
    m.label("qa_w");
    m.e.mov_r_imm32(R::rcx, b'\\' as i32);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("qa_lp");
    m.label("qa_ret");
    m.e.mov_r(R::rax, R::r9);
    m.e.ret();
}

/// rt_repr_len(rdi=Val*, rsi=nested) → rax=repr 字节长（容器元素恒按 nested=1 递归——fmt_nested）
fn emit_repr_len(m: &mut Em) {
    m.label("rt_repr_len");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    // M8：浮点草稿 128B→512B 下沉帧底（全域输出 ~345B 曾写穿保存寄存器与返址；
    // 计数槽 −192/−200/−208 在草稿区之外不受影响）
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 688);
    m.e.mov_r(R::r12, R::rdi); // Val*
    m.e.mov_r(R::r13, R::rsi); // nested
                               // D102：打印深度护栏——超 64 层截断为〈…〉（9B；打印无错误通道，
                               // 与树 fmt_depth 同形；D098 的「受控 die」由此条取代）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 64);
    m.jcc(Cc::Be, "rl_dok");
    m.e.mov_r_imm32(R::rax, 9);
    m.jmp("rl_ret");
    m.label("rl_dok");
    m.e.mov_rm_r(mem(R::rbp, -216), R::r13);
    m.e.mov_r(R::rax, mem(R::r12, 0));
    // INT：十进制位数（幅值路径，MIN 亦正确）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Ne, "rl_ni");
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 63); // 负号
    m.e.mov_r(R::r8, R::rcx); // 负号位数
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "rl_pos");
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.label("rl_pos");
    m.e.mov_r_imm32(R::r9, 10);
    m.e.mov_r_imm32(R::rcx, 1); // n
    m.label("rl_ilp");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 10);
    m.jcc(Cc::B, "rl_idn");
    m.e.alu_r_rm(AluOp::Xor, R::rdx, R::rdx);
    m.e.div_rm(OpRm::Reg(R::r9));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("rl_ilp");
    m.label("rl_idn");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r8);
    m.e.mov_r(R::rax, R::rcx);
    m.jmp("rl_ret");
    // FLT：rt_flt_to_buf 试写栈缓冲取长
    m.label("rl_ni");
    // BIG（M5b）：rt_big_to_str 现转取长（bump 永生——台账 D044 同族；与 ra_ni 的 BIG 臂配对）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Ne, "rl_nbig");
    m.e.mov_r(R::rdi, mem(R::r12, 8));
    m.call("rt_big_to_str");
    m.e.mov_r(R::rax, mem(R::rax, 8));
    m.jmp("rl_ret");
    m.label("rl_nbig");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FLT as i8);
    m.jcc(Cc::Ne, "rl_nf");
    m.e.mov_r(R::rdi, mem(R::r12, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -688));
    m.call("rt_flt_to_buf");
    m.jmp("rl_ret");
    // STR：字节长（嵌套加引号 2）
    m.label("rl_nf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Ne, "rl_ns");
    m.e.mov_r(R::rdi, mem(R::r12, 8)); // StrObj*
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "rl_s0");
    m.call("rt_qesc_len"); // D339：与 引 同一转义核
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 2);
    m.jmp("rl_ret");
    m.label("rl_s0");
    m.e.mov_r(R::rax, mem(R::rdi, 8));
    m.jmp("rl_ret");
    // BOOL：true/false
    m.label("rl_ns");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BOOL as i8);
    m.jcc(Cc::Ne, "rl_nb");
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rax, S_TRUE.len() as i32);
    m.jcc(Cc::Ne, "rl_ret");
    m.e.mov_r_imm32(R::rax, S_FALSE.len() as i32);
    m.jmp("rl_ret");
    // NULL：空
    m.label("rl_nb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Ne, "rl_nn");
    m.e.mov_r_imm32(R::rax, S_NULL.len() as i32);
    m.jmp("rl_ret");
    // FN：〈函数 名〉——复用 rt_fn_to_str 取长
    m.label("rl_nn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FN as i8);
    m.jcc(Cc::Ne, "rl_nfn");
    m.e.mov_r(R::rdi, mem(R::r12, 8));
    m.call("rt_fn_to_str");
    m.e.mov_r(R::rax, mem(R::rax, 8));
    m.jmp("rl_ret");
    // BUILTIN：〈内置函数〉
    m.label("rl_nfn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BUILTIN as i8);
    m.jcc(Cc::Ne, "rl_nbu");
    m.e.mov_r_imm32(R::rax, S_BUILTIN.len() as i32);
    m.jmp("rl_ret");
    // ARR：2 + Σ(元素(nested=1)) + 2*(n-1)
    m.label("rl_nbu");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Ne, "rl_na");
    m.e.mov_r(R::r15, mem(R::r12, 8)); // obj
    m.e.mov_r_imm32(R::r14, 2); // total
    m.e.mov_r(R::rax, mem(R::r15, ARR_ELEMS));
    m.e.mov_rm_r(mem(R::rbp, -192), R::rax); // 元素游标
    m.e.mov_r(R::rax, mem(R::r15, ARR_LEN));
    m.e.mov_rm_r(mem(R::rbp, -200), R::rax); // 剩余计数
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rbp, -208), R::rax); // 首元素旗标
    m.label("rl_alp");
    m.e.mov_r(R::rcx, mem(R::rbp, -200));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "rl_adn");
    m.e.mov_r(R::rcx, mem(R::rbp, -208));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "rl_afirst");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 2); // ", "
    m.label("rl_afirst");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -208), R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -192));
    // D098：嵌套深度＋1（曾恒传 1——护栏深度不累计，环检失效）
    m.e.mov_r(R::rsi, mem(R::rbp, -216));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.call("rt_repr_len");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r14), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -192), 16);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -200), 1);
    m.jmp("rl_alp");
    m.label("rl_adn");
    m.e.mov_r(R::rax, R::r14);
    m.jmp("rl_ret");
    // DICT：2 + Σ('"'+key+'": '+值(nested=1)) + 2*(n-1)
    m.label("rl_na");
    m.e.mov_r(R::r15, mem(R::r12, 8)); // obj
    m.e.mov_r_imm32(R::r14, 2); // total
    m.e.mov_r(R::rax, mem(R::r15, DICT_ENTRIES));
    m.e.mov_rm_r(mem(R::rbp, -192), R::rax); // entry 游标
    m.e.mov_r(R::rax, mem(R::r15, DICT_LEN));
    m.e.mov_rm_r(mem(R::rbp, -200), R::rax); // 剩余计数
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rbp, -208), R::rax); // 首项旗标
    m.label("rl_dlp");
    m.e.mov_r(R::rcx, mem(R::rbp, -200));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "rl_adn2");
    m.e.mov_r(R::rcx, mem(R::rbp, -208));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "rl_dfirst");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 2); // ", "
    m.label("rl_dfirst");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -208), R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -192));
    m.e.mov_r(R::rdi, mem(R::rdi, ENT_KEY)); // key StrObj*
    m.call("rt_qesc_len"); // D339：键走同一转义核
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 4); // 引号×2 + ": "
    m.e.alu_r_rm(AluOp::Add, R::r14, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -192));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), ENT_TAG as i8);
    // D098：嵌套深度＋1（曾恒传 1——护栏深度不累计，环检失效）
    m.e.mov_r(R::rsi, mem(R::rbp, -216));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.call("rt_repr_len");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r14), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -192), ENT_SIZE as i8);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -200), 1);
    m.jmp("rl_dlp");
    m.label("rl_adn2");
    m.e.mov_r(R::rax, R::r14);
    m.label("rl_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 688);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_repr_app(rdi=Val*, rsi=cursor, rdx=nested) → rax=新 cursor（repr 追加写入；
/// 总长由 rt_repr_len 预付——两函数对同一 Val 必须产出等量字节）
fn emit_repr_app(m: &mut Em) {
    m.label("rt_repr_app");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 96); // itoa 草稿 32B + 余量（D098 扩 32B 容深度槽 −80）
    m.e.mov_r(R::r12, R::rdi); // Val*
    m.e.mov_r(R::r15, R::rsi); // cursor
    m.e.mov_r(R::r14, R::rdx); // nested
                               // D102：打印深度护栏——超 64 层写〈…〉并前移 9B（与 rt_repr_len 的 9 同判）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r14), 64);
    m.jcc(Cc::Be, "ra_dok");
    m.e.mov_r_imm64(R::r10, 0x80E3_A680_E288_80E3); // 〈…〉前 8 字节
    m.e.mov_rm_r(mem(R::r15, 0), R::r10);
    m.e.mov_r_imm32(R::rax, 0x89); // 末字节 〉（字节形仅 al/cl/dl/bl）
    m.e.mov_rm8_r8(mem(R::r15, 8), R::rax);
    m.e.mov_r(R::rax, R::r15);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 9);
    m.jmp("ra_ret");
    m.label("ra_dok");
    m.e.mov_rm_r(mem(R::rbp, -80), R::r14);
    m.e.mov_r(R::rax, mem(R::r12, 0));
    // INT：rt_int_to_buf 草稿区 [rbp-72] 排他尾向下写 → 拷贝
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Ne, "ra_ni");
    m.e.mov_r(R::rdi, mem(R::r12, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -72));
    m.call("rt_int_to_buf");
    m.e.mov_r(R::r9, R::rax); // len——rt_memcpy 不碰 r9
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -72));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::rax); // 起点
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r9);
    m.jmp("ra_ret");
    // FLT：rt_flt_to_buf 直写 cursor（len 与 repr_len 同源）
    m.label("ra_ni");
    // M5b：BIG → rt_big_to_str → 拷字节（配对 repr_len 的 BIG 臂）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Ne, "ra_nbig");
    m.e.mov_r(R::rdi, mem(R::r12, 8));
    m.call("rt_big_to_str");
    m.e.mov_r(R::r9, mem(R::rax, 8)); // len——memcpy 不碰 r9
    m.e.lea_r_m(R::rsi, Mem::disp(R::rax, 16)); // bytes（M5b-9：曾漏 +16 拷了 obj 头）
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r9);
    m.jmp("ra_ret");
    m.label("ra_nbig");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FLT as i8);
    m.jcc(Cc::Ne, "ra_nf");
    m.e.mov_r(R::rdi, mem(R::r12, 8));
    m.e.mov_r(R::rsi, R::r15);
    m.call("rt_flt_to_buf");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r15);
    m.jmp("ra_ret");
    // STR：裸拷；嵌套加半角引号（D034）
    m.label("ra_nf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Ne, "ra_ns");
    m.e.mov_r(R::r13, mem(R::r12, 8)); // StrObj*
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Eq, "ra_sgo");
    m.e.mov_r_imm32(R::rax, b'"' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.e.mov_r(R::rdi, R::r13);
    m.e.mov_r(R::rsi, R::r15);
    m.call("rt_qesc_app"); // D339：与 引 同一转义核
    m.e.mov_r(R::r15, R::rax);
    m.e.mov_r_imm32(R::rax, b'"' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.e.mov_r(R::rax, R::r15);
    m.jmp("ra_ret");
    m.label("ra_sgo");
    m.e.mov_r(R::r9, mem(R::r13, 8)); // len（memcpy 不碰 r9）
    m.e.mov_r(R::rdi, R::r15);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r13, 16));
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, R::r15, R::r9);
    m.e.mov_r(R::rax, R::r15);
    m.jmp("ra_ret");
    // BOOL / NULL / BUILTIN：静态串（emit_typ_piece 以 r15 为游标——同约定）
    m.label("ra_ns");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BOOL as i8);
    m.jcc(Cc::Ne, "ra_nb");
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "ra_bt");
    emit_typ_piece(m, S_FALSE);
    m.jmp("ra_bdone");
    m.label("ra_bt");
    emit_typ_piece(m, S_TRUE);
    m.label("ra_bdone");
    m.e.mov_r(R::rax, R::r15);
    m.jmp("ra_ret");
    m.label("ra_nb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Ne, "ra_nn");
    emit_typ_piece(m, S_NULL);
    m.e.mov_r(R::rax, R::r15);
    m.jmp("ra_ret");
    m.label("ra_nn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BUILTIN as i8);
    m.jcc(Cc::Ne, "ra_nbu");
    emit_typ_piece(m, S_BUILTIN);
    m.e.mov_r(R::rax, R::r15);
    m.jmp("ra_ret");
    // FN：rt_fn_to_str → 拷贝
    m.label("ra_nbu");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FN as i8);
    m.jcc(Cc::Ne, "ra_nfn");
    m.e.mov_r(R::rdi, mem(R::r12, 8));
    m.call("rt_fn_to_str");
    m.e.mov_r(R::r9, mem(R::rax, 8)); // len
    m.e.lea_r_m(R::rsi, Mem::disp(R::rax, 16));
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r9);
    m.e.mov_r(R::rax, R::r15);
    m.jmp("ra_ret");
    // ARR：'[' 元素(nested=1) ', ' … ']'
    m.label("ra_nfn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Ne, "ra_na");
    m.e.mov_r_imm32(R::rax, b'[' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.e.mov_r(R::r13, mem(R::r12, 8)); // obj
    m.e.mov_r(R::rax, mem(R::r13, ARR_ELEMS));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 元素游标
    m.e.mov_r(R::rax, mem(R::r13, ARR_LEN));
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // 剩余计数
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // 首元素旗标
    m.label("ra_alp");
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "ra_adn");
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "ra_afirst");
    m.e.mov_r_imm32(R::rax, b',' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.mov_r_imm32(R::rax, b' ' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 1), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 2);
    m.label("ra_afirst");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.e.mov_r(R::rsi, R::r15);
    // D098：嵌套深度＋1（曾恒传 1——护栏深度不累计，环检失效）
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1);
    m.call("rt_repr_app");
    m.e.mov_r(R::r15, R::rax);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -48), 16);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -56), 1);
    m.jmp("ra_alp");
    m.label("ra_adn");
    m.e.mov_r_imm32(R::rax, b']' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.e.mov_r(R::rax, R::r15);
    m.jmp("ra_ret");
    // DICT：'{' '"键": 值 ', ' … '}'
    m.label("ra_na");
    m.e.mov_r_imm32(R::rax, b'{' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.e.mov_r(R::r13, mem(R::r12, 8)); // obj
    m.e.mov_r(R::rax, mem(R::r13, DICT_ENTRIES));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // entry 游标
    m.e.mov_r(R::rax, mem(R::r13, DICT_LEN));
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // 剩余计数
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // 首项旗标
    m.label("ra_dlp");
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "ra_ddn");
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "ra_dfirst");
    m.e.mov_r_imm32(R::rax, b',' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.mov_r_imm32(R::rax, b' ' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 1), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 2);
    m.label("ra_dfirst");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    // '"' + key + '"' + ':' + ' '
    m.e.mov_r_imm32(R::rax, b'"' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.mov_r(R::rdi, mem(R::rax, ENT_KEY)); // key StrObj*
    m.e.mov_r(R::rsi, R::r15);
    m.call("rt_qesc_app"); // D339：键走同一转义核
    m.e.mov_r(R::r15, R::rax);
    m.e.mov_r_imm32(R::rax, b'"' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.mov_r_imm32(R::rcx, b':' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 1), R::rcx);
    m.e.mov_r_imm32(R::rcx, b' ' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 2), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 3);
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), ENT_TAG as i8);
    m.e.mov_r(R::rsi, R::r15);
    // D098：嵌套深度＋1（曾恒传 1——护栏深度不累计，环检失效）
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1);
    m.call("rt_repr_app");
    m.e.mov_r(R::r15, R::rax);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -48), ENT_SIZE as i8);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -56), 1);
    m.jmp("ra_dlp");
    m.label("ra_ddn");
    m.e.mov_r_imm32(R::rax, b'}' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.e.mov_r(R::rax, R::r15);
    m.label("ra_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 96); // D098：帧 64→96 与入口同步
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_streq(rdi/rsi=StrObj*) → rax=0/1。叶子：只碰 caller-saved（字典扫描环跨调用
/// 持 rbx=entries，bl 装字节会改写基址低位——M4-6）；8A 形不清高 56 位，装字节前
/// 必须 xor 归零——否则 64 位 cmp 混入调用方残值，等否随调用方漂移（M4-6b）
fn emit_streq(m: &mut Em) {
    m.label("rt_streq");
    m.e.mov_r(R::rdx, mem(R::rdi, 8));
    m.e.mov_r(R::r10, mem(R::rsi, 8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::r10);
    m.jcc(Cc::Ne, "se_ne");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 16);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 16);
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::r10), R::r10); // 计数器（长度比较后 r10 已死）
    m.label("se_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::rdx);
    m.jcc(Cc::Ae, "se_eq");
    // 8A 形 mov 不清高 56 位——xor 先归零再装字节，64 位 cmp 才是纯字节比
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rax), R::rax);
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rcx), R::rcx);
    m.e.mov_r8_rm8(R::rcx, mem(R::rsi, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Ne, "se_ne");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("se_lp");
    m.label("se_eq");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
    m.label("se_ne");
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rax), R::rax);
    m.e.ret();
}

/// rt_str_cat(rdi/rsi=StrObj*) → rax=新 StrObj*（+ 的文字分支；bump 新分配，别名永不见变异）
fn emit_str_cat(m: &mut Em) {
    m.label("rt_str_cat");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r15);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 8);
    m.e.mov_r(R::r15, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.mov_r(R::r10, mem(R::r13, 8));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10);
    // D324：文字拼接长度先验进位——u64 回绕会把「超长」变「小值」，
    // 绕过 rt_str_new 的剩余字节守卫（Go concatstrings「l+n < l」同判）。
    m.jcc(Cc::B, "sc_oom");
    m.call("rt_str_new");
    m.e.mov_r(R::r14, R::rax); // bytes
    m.e.mov_r(R::rdi, R::r14);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::r10, mem(R::r15, 8));
    m.e.mov_r(R::rdi, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r13, 16));
    m.e.mov_r(R::rdx, mem(R::r13, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, R::r14);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 16);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 8);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::rbp);
    m.e.ret();
    // D324：拼接长度进位单点——与 rt_str_new 的 OOM 同文同码；rt_die 不返回。
    m.label("sc_oom");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_OOM));
    m.e.mov_r_imm32(R::rsi, MSG_OOM.len() as i32);
    emit_code(m, errcode::classify(MSG_OOM));
    m.call("rt_die");
}

/// rt_str_grow(rdi=StrObj* x, rsi=StrObj* b) → rax=StrObj*（D202 自拼热延伸——+ 的文字分支
/// 在 FuseBin 同槽形下的加速通道）。
/// 快臂：x==HotPtr 且 Bump==HotEnd（双闸＝对象同一性：bump 单调，HotPtr/HotEnd 对
/// 恰好唯一标识上次注册产物）→ Bump 回拨至 x、重分配 align16(16+len1+len2)（rt_str_new
/// 同式）、只拷 b 段（b==x 时读写区间 [0,len1)→[len1,2len1) 恒不相交——memcpy 安全）、
/// [x+8] 改长——左段零拷贝，O(n) 摊还＋内存 O(最终长)。
/// 慢臂：rt_str_cat（同语义新分配——别名安全与本例程无关，编译面清洁体闸保证，D202 立法）。
/// 两臂尾部都注册 {产物, Bump}（热环自热——首轮冷启动即注册）；循环出口 HotReset 清零。
fn emit_str_grow(m: &mut Em) {
    m.label("rt_str_grow");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r15);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 8);
    m.e.mov_r(R::r15, R::rdi); // x
    m.e.mov_r(R::r13, R::rsi); // b
    // —— 快臂闸：x == HotPtr && Bump == HotEnd ——
    m.mov_r_sym(R::r14, DataSym::HotPtr);
    m.e.mov_r(R::r14, mem(R::r14, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r15), R::r14);
    m.jcc(Cc::Ne, "sg_slow");
    m.mov_r_sym(R::r14, DataSym::Bump);
    m.e.mov_r(R::r14, mem(R::r14, 0)); // 当前 bump
    m.mov_r_sym(R::r10, DataSym::HotEnd);
    m.e.mov_r(R::r10, mem(R::r10, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r14), R::r10);
    m.jcc(Cc::Ne, "sg_slow");
    // —— 快臂：回拨 Bump → 重分配 → 只拷 b 段 ——
    m.mov_r_sym(R::r10, DataSym::Bump);
    m.e.mov_rm_r(mem(R::r10, 0), R::r15); // Bump = x（回拨；OOM die 走 fatal 无需还原）
    m.e.mov_r(R::r14, mem(R::r15, 8)); // len1
    m.e.mov_r(R::rcx, mem(R::r13, 8)); // len2
    m.e.mov_r(R::rdx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rcx); // total
    // D325：先看长度加总进位，再比「x 起剩余量」；两道都过，total+31 才不可能回绕。
    m.jcc(Cc::B, "sg_oom");
    m.mov_r_sym(R::r10, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::r15); // HeapEnd−x
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::r10);
    m.jcc(Cc::A, "sg_oom");
    m.e.lea_r_m(R::rax, Mem::disp(R::rdx, 31));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), -16); // s2（rt_str_new 同式）
    m.e.mov_r(R::r11, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::rax); // 新分配末尾
    m.mov_r_sym(R::r10, DataSym::HeapEnd); // HeapEnd＝边界地址本身（非存值单元——bump_block 同判）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r10);
    m.jcc(Cc::Be, "sg_fit");
    m.label("sg_oom");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_OOM));
    m.e.mov_r_imm32(R::rsi, MSG_OOM.len() as i32);
    emit_code(m, errcode::classify(MSG_OOM)); // D107：发射器装码（与 rt_str_new 同文同码）
    m.call("rt_die");
    m.label("sg_fit");
    m.mov_r_sym(R::r10, DataSym::Bump);
    m.e.mov_rm_r(mem(R::r10, 0), R::r11); // Bump = 新末尾
    // 注册热环 {x, 新末尾}
    m.mov_r_sym(R::r10, DataSym::HotPtr);
    m.e.mov_rm_r(mem(R::r10, 0), R::r15);
    m.mov_r_sym(R::r10, DataSym::HotEnd);
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    // 只拷 b 段：dst = x+16+len1、src = b+16、cnt = len2
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r14);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r13, 16));
    m.e.mov_r(R::rdx, mem(R::r13, 8)); // len2
    m.call("rt_memcpy");
    // 改长（rt_memcpy 碰 rax/rdx/rsi/rdi——total 重算）
    m.e.mov_r(R::r10, mem(R::r13, 8));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::r10);
    m.e.mov_rm_r(mem(R::r15, 8), R::rdx);
    m.e.mov_r(R::rax, R::r15);
    m.jmp("sg_done");
    // —— 慢臂：rt_str_cat 新分配（分配于顶） ——
    m.label("sg_slow");
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_str_cat");
    // 注册 {rax, 当前 Bump}
    m.mov_r_sym(R::r10, DataSym::HotPtr);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax);
    m.mov_r_sym(R::r10, DataSym::Bump);
    m.e.mov_r(R::rdx, mem(R::r10, 0));
    m.mov_r_sym(R::r10, DataSym::HotEnd);
    m.e.mov_rm_r(mem(R::r10, 0), R::rdx);
    m.label("sg_done");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 8);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

// ==================== M3：函数与闭包（帧切换 / cell / 护栏） ====================

/// rt_cell_new(rdi = Val*) → rax = CellObj*（bump 24B；rc=1——永生台账同字符串）
fn emit_cell_new(m: &mut Em) {
    m.label("rt_cell_new");
    m.e.mov_r(R::r10, R::rdi); // Val*（后续 rdi 让位于诊断）
    m.mov_r_sym(R::rsi, DataSym::Bump);
    m.e.mov_r(R::rcx, mem(R::rsi, 0)); // obj
    // D325：固定 32B 也走「剩余量」前置判；Bump 近顶时不先做 end 相加。
    m.mov_r_sym(R::rax, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rcx);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 32);
    m.jcc(Cc::B, "cn_oom");
    m.e.lea_r_m(R::rdx, Mem::disp(R::rcx, 32)); // 24B 取 16 对齐
    m.mov_r_sym(R::rax, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::rax);
    m.jcc(Cc::Be, "cn_ok");
    m.label("cn_oom");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_OOM));
    m.e.mov_r_imm32(R::rsi, MSG_OOM.len() as i32);
    emit_code(m, errcode::classify(MSG_OOM)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die");
    m.label("cn_ok");
    m.e.mov_rm_r(mem(R::rsi, 0), R::rdx); // bump = end
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax); // rc
    m.e.mov_r(R::rax, mem(R::r10, 0));
    m.e.mov_rm_r(mem(R::rcx, CELL_TAG), R::rax);
    m.e.mov_r(R::rax, mem(R::r10, 8));
    m.e.mov_rm_r(mem(R::rcx, CELL_PAY), R::rax);
    m.e.mov_r(R::rax, R::rcx);
    m.e.ret();
}

/// rt_closure_new(rdi = ProtoInfo*, rsi = nups) → rax = ClosureObj*（ups 由调用方随后填充）
fn emit_closure_new(m: &mut Em) {
    m.label("rt_closure_new");
    // D325：先以「剩余量/8」给 nups 封顶，再算 8*nups+39——防 shl/lea 回绕成小 size。
    m.e.mov_r(R::r10, R::rdi); // info
    m.e.mov_r(R::r11, R::rsi); // nups
    m.mov_r_sym(R::rsi, DataSym::Bump);
    m.e.mov_r(R::rcx, mem(R::rsi, 0)); // obj
    m.mov_r_sym(R::rax, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rcx); // avail
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 3); // max nups = avail/8
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::rax);
    m.jcc(Cc::A, "co_oom");
    m.e.mov_r(R::rax, R::r11);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 3);
    m.e.lea_r_m(R::rax, Mem::disp(R::rax, 39)); // 24 头 + 15 垫
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), -16);
    m.e.mov_r(R::rdx, R::rcx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rax); // end
    m.mov_r_sym(R::rax, DataSym::HeapEnd);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::rax);
    m.jcc(Cc::Be, "co_ok");
    m.label("co_oom");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_OOM));
    m.e.mov_r_imm32(R::rsi, MSG_OOM.len() as i32);
    emit_code(m, errcode::classify(MSG_OOM)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die");
    m.label("co_ok");
    m.e.mov_rm_r(mem(R::rsi, 0), R::rdx);
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax); // rc
    m.e.mov_rm_r(mem(R::rcx, CLOS_INFO), R::r10);
    m.e.mov_rm_r(mem(R::rcx, CLOS_NUPS), R::r11);
    m.e.mov_r(R::rax, R::rcx);
    m.e.ret();
}

/// rt_die_deep(rdi = 帧数, rsi = 名指针, rdx = 名长)：拼装「递归过深（栈 N 层，顶层 名）」→ rt_die
/// （名长 0 → "?'——VM 的 name None → "?" 同形）
fn emit_die_deep(m: &mut Em) {
    m.label("rt_die_deep");
    emit_code(m, "递归过深"); // D107：合成器入口装码（消息动态拼装，码固定）
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    // 帧分配（M3 修复）：下方数字草稿区 [rbp-64] 必须落在本帧内——
    // 无此分配则草稿悬于 rsp 之下，与 rt_int_to_buf 自身的局部量互砸（帧数被地址残骸覆写）。
    // 本函数终于 rt_die（进程退出），无需恢复栈。
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 64);
    // r12=帧数 r13=名指针（空则 ?）r14=名长
    m.e.mov_r(R::r12, R::rdi);
    // M3 修复：帧数另存本帧槽——下方 r12 会被改存 bytes 头，位数转换不得再读 r12
    m.e.mov_rm_r(mem(R::rbp, -72), R::rdi);
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Ne, "dd_named");
    m.mov_r_sym(R::r13, DataSym::Static(S_QM));
    m.e.mov_r_imm32(R::r14, S_QM.len() as i32);
    m.jmp("dd_len");
    m.label("dd_named");
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::r14, R::rdx);
    m.label("dd_len");
    // 总长 = A + 20(位数) + B + 名 + C → rt_str_new；r12 退役改存 bytes 头
    m.e.mov_r_imm32(
        R::rdi,
        DEEP_A.len() as i32 + 20 + DEEP_B.len() as i32 + DEEP_C.len() as i32,
    );
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r14);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 游标
    m.e.mov_r(R::r12, R::rax); // bytes 头
                               // A
    m.e.mov_r(R::rdi, R::r15);
    m.mov_r_sym(R::rsi, DataSym::Static(DEEP_A));
    m.e.mov_r_imm32(R::rdx, DEEP_A.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::r10, DEEP_A.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
    // 位数（rt_int_to_buf 排他尾向下写——栈草稿区 [rbp-64]；帧数取自 [rbp-72]）
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -64));
    m.call("rt_int_to_buf");
    m.e.mov_r(R::r9, R::rax); // len——rt_memcpy 不碰 r9
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -64));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::rax);
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r9);
    // B
    m.e.mov_r(R::rdi, R::r15);
    m.mov_r_sym(R::rsi, DataSym::Static(DEEP_B));
    m.e.mov_r_imm32(R::rdx, DEEP_B.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::r10, DEEP_B.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
    // 名
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r(R::rdx, R::r14);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r14);
    // C
    m.e.mov_r(R::rdi, R::r15);
    m.mov_r_sym(R::rsi, DataSym::Static(DEEP_C));
    m.e.mov_r_imm32(R::rdx, DEEP_C.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::r10, DEEP_C.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
    // rt_die(bytes 头, len = 尾 − 头)
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdi, R::r12);
    m.call("rt_die");
}

/// rt_fn_to_str(rdi = ClosureObj*) → rax = StrObj*（〈函数 名〉 / 〈函数〉——D034 打印形）
fn emit_fn_to_str(m: &mut Em) {
    m.label("rt_fn_to_str");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.mov_r(R::r13, R::rdi); // ClosureObj*
    m.e.mov_r(R::rax, mem(R::r13, CLOS_INFO)); // info*
    m.e.mov_r(R::r15, mem(R::rax, INF_NAME_PTR)); // 名指针（0 = 无名）
    m.e.mov_r(R::r14, mem(R::rax, INF_NAME_LEN));
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Ne, "ft_len");
    m.e.mov_r_imm32(R::r14, 0);
    m.label("ft_len");
    // D127：空格只随名走（value.rs 无名 = 〈函数〉 四码点）——曾无名也搬全前缀
    // （含尾空格）→ 〈函数␠〉 五码点，转字与 D034 打印形两端分裂，fuzz 实锤。
    // 分配 = 裸前缀 9 + 名段 + 尾 3，有名再补空格一字节；
    // r10 = 前缀长（rt_memcpy 叶例程保 r10），无名裸 9，有名全 10。
    m.e.mov_r_imm32(R::rdi, (FN_PREFIX.len() - 1 + FN_SUFFIX.len()) as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r14);
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Eq, "ft_alloc");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.label("ft_alloc");
    m.call("rt_str_new");
    m.e.mov_r(R::r13, R::rax); // bytes 头（ClosureObj* 已退役）
    m.e.mov_r(R::rcx, R::rax); // 游标
    m.e.mov_r_imm32(R::r10, FN_PREFIX.len() as i32 - 1);
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Eq, "ft_pfx");
    m.e.mov_r_imm32(R::r10, FN_PREFIX.len() as i32);
    m.label("ft_pfx");
    m.e.mov_r(R::rdi, R::rcx);
    m.mov_r_sym(R::rsi, DataSym::Static(FN_PREFIX));
    m.e.mov_r(R::rdx, R::r10);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Eq, "ft_suf");
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r(R::rdx, R::r14);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r14);
    m.label("ft_suf");
    m.e.mov_r(R::rdi, R::rcx);
    m.mov_r_sym(R::rsi, DataSym::Static(FN_SUFFIX));
    m.e.mov_r_imm32(R::rdx, FN_SUFFIX.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::r10, FN_SUFFIX.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::rdx, R::rcx);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r13); // len = 尾 − 头
    m.e.mov_rm_r(mem(R::r13, -8), R::rdx);
    m.e.mov_r(R::rax, R::r13);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_call(rdi = 被调 Val*, rsi = 调用方 rbp, rdx = 实参 0 的 tag 偏移（负）,
///          rcx = 实参数, r8 = 结果目标 tag 偏移) → rax = tag, rdx = payload
///
/// 语义与 VM Ins::Call 逐条对齐：tag 非函数 → 诊断（rt_die_typ 动态全表类型名——
/// 严查 2026-10-28：曾静态四选一，ARR/DICT 被归「数」）；帧深 > 2000 → 递归过深
/// （栈 N 层，顶层=调用方名）；实参超 → 参数过多；
/// 缺参/缺省由被调方序言裁决。upvalue 指针预写进未生的被调帧
/// （call 前纯 mov——零调用，无穿掠风险）；argc/argsbase 经 r9/r10 交序言。
/// ABI（S6 前置债 A 续案定影）：被调方仅须保全 rbp/rsp——rax/rcx/rdx/rbx/rsi/rdi/
/// r8–r15 皆可改写（尾部 dst 写取帧存调用方 rbp，不依赖 r13 存活）。
fn emit_call(m: &mut Em) {
    m.label("rt_call");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    // [rbp-40]=dst 偏移 [rbp-48]=旧 CurInfo [rbp-56]=调用方 rbp（自持）
    // [rbp-64]=调用方 CurLine（D125：被调函数的 Line 不得污染调用方——
    // 调用返回后语句中段的 die 曾报被调函数体末行，fuzz 实锤 seed 3349；
    // D064「错误发生语句的物理行」的帧级兑现）；
    // r12=被调 Val* r13=调用方 rbp（仅调用前有效）r14=argoff r15=argc
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::r14, R::rdx);
    m.e.mov_r(R::r15, R::rcx);
    m.e.mov_rm_r(mem(R::rbp, -40), R::r8);
    // 调用方 CurLine 入帧（D125）：被调期间 CurLine 归被调所有（其体内 die
    // 报体内行，D064 契约不变）；返回时复原调用方行
    m.mov_r_sym(R::rax, DataSym::CurLine);
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    // 调用方 rbp 自持入帧（S6 前置债 A 续案）：尾部 dst 写曾直取 r13——被调方
    // 若改写 r13（cgen.rs BIG 路径 staging／rt_numscan 立即数）即写穿任意堆址
    //（16 字节 Val{NULL,0} 践踏，bx 产码字节 1420 定影）。ABI 自此收窄：
    // 被调方仅须保全 rbp/rsp，r13 与其余寄存器皆可改写。
    m.e.mov_rm_r(mem(R::rbp, -56), R::r13);
    // —— tag 分派（r12 低三位=100 禁直访——经 rax 中转，M2 教训） ——
    // 严查对齐（2026-10-28）：类型名改 rt_die_typ 动态全表（曾静态四选一——
    // ARR/DICT 被归「数」，VM type_name 为「数组/字典」；m3_diagnostics 钉死侧翻转）
    m.e.mov_r(R::rax, R::r12);
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FN as i8);
    m.jcc(Cc::Eq, "rc_fn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BUILTIN as i8);
    m.jcc(Cc::Eq, "rc_builtin");
    die_typ_static(m, MSG_CALL_T, R::rax);
    // —— 内置分派（M4a）：rt_builtin(id, argc, args 基址) → (rax,rdx)=Val，cgen 落 dst ——
    m.label("rc_builtin");
    m.e.mov_r(R::rax, R::r12);
    m.e.mov_r(R::rdi, mem(R::rax, 8)); // id（r12 经 rax 中转——低三位 100 教训）
    m.e.mov_r(R::rsi, R::r15); // argc
    m.e.mov_r(R::rdx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::r13); // args 基址 = 调用方 rbp + argoff
    m.call("rt_builtin");
    // D125：复原调用方 CurLine（对称保存——内置虽不写 CurLine，恢复恒开销
    // 两指令换双路径形状一致，镜像转录零分叉）
    m.mov_r_sym(R::r11, DataSym::CurLine);
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.mov_rm_r(mem(R::r11, 0), R::rcx);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
    // —— 递归护栏（界＝[DepthMax]，缺省 2000＝VM frames.len() > 2000；计数含
    // main=1，_start 置底）——
    m.label("rc_fn");
    m.mov_r_sym(R::rax, DataSym::Depth);
    m.e.mov_r(R::rax, mem(R::rax, 0));
    // D385：界读 [DepthMax]（档位槽，缺省 2000）——工具链档位可抬，使语言级
    // 深度护栏先于内部护栏生效
    m.mov_r_sym(R::rcx, DataSym::DepthMax);
    m.e.mov_r(R::rcx, mem(R::rcx, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Be, "rc_depth_ok");
    // 顶层名取自 CurInfo（= 调用方）
    m.mov_r_sym(R::rcx, DataSym::CurInfo);
    m.e.mov_r(R::rcx, mem(R::rcx, 0));
    m.e.mov_r(R::rsi, mem(R::rcx, INF_NAME_PTR));
    m.e.mov_r(R::rdx, mem(R::rcx, INF_NAME_LEN));
    m.e.mov_r(R::rdi, R::rax); // 帧数
    m.call("rt_die_deep");
    m.label("rc_depth_ok");
    // —— 实参数检查（参数过多——缺参由序言裁决） ——
    m.e.mov_r(R::rax, R::r12);
    m.e.mov_r(R::rax, mem(R::rax, 8)); // ClosureObj*
    m.e.mov_r(R::rbx, mem(R::rax, CLOS_INFO)); // info*
    m.e.mov_r(R::rdx, mem(R::rbx, INF_NPARAMS));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r15), R::rdx);
    m.jcc(Cc::Be, "rc_argc_ok");
    m.e.mov_r(R::rdi, mem(R::rbx, INF_TOOMANY_PTR));
    m.e.mov_r(R::rsi, mem(R::rbx, INF_TOOMANY_LEN));
    emit_code(m, "参数个数"); // D107：Raw 消息（参数过多）同族定码
    m.call("rt_die");
    m.label("rc_argc_ok");
    // —— 帧深 +1；CurInfo 切换（旧值存栈） ——
    m.mov_r_sym(R::rax, DataSym::Depth);
    m.e.mov_r(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    m.mov_r_sym(R::rax, DataSym::CurInfo);
    m.e.mov_r(R::rcx, mem(R::rax, 0));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rcx);
    m.e.mov_rm_r(mem(R::rax, 0), R::rbx);
    // —— upvalue 预写：目标帧 rbp = rsp − 16（call 压返址 + 被调 push rbp 恰落此） ——
    m.e.mov_r(R::rcx, OpRm::Reg(R::rsp));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 16);
    m.e.mov_r(R::rax, R::r12);
    m.e.mov_r(R::rax, mem(R::rax, 8)); // ClosureObj*（rax 已被 CurInfo 走位，重取）
    m.e.mov_r(R::r11, mem(R::rax, CLOS_NUPS)); // nups
    m.e.lea_r_m(R::rdx, Mem::disp(R::rax, CLOS_UPS)); // ups 游标（obj 内联数组）
    m.e.mov_r(R::r9, mem(R::rbx, INF_UPOFF)); // upoff
    m.e.mov_r(R::rax, R::rcx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r9); // 槽基（= callee_rbp + upoff）
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8)); // u = 0
    m.label("rc_up_loop");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::r11);
    m.jcc(Cc::Ae, "rc_up_done");
    m.e.mov_r(R::r9, mem(R::rdx, 0)); // cell 指针
    m.e.mov_rm_r(mem(R::rax, -8), R::r9);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("rc_up_loop");
    m.label("rc_up_done");
    // —— 实参移交序言：r10 = 实参基址 r9 = argc ——
    m.e.mov_r(R::r10, R::r13);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.mov_r(R::r9, R::r15);
    // —— 进被调方（rax = tag, rdx = payload 返回约定） ——
    // D212：派发站点双标签——rc_dispatch_ret＝昙雪帧返回址的精确判据
    //（die_hard 走链分类法：恰此一址＝被调方帧；helper 被 rt_call 调入者
    // 返回址在域内他处——不再用域界启发，p2 重复帧实证裁汰）
    m.label("rc_dispatch");
    m.e.mov_r(R::r11, mem(R::rbx, INF_ENTRY));
    m.e.call_rm(OpRm::Reg(R::r11));
    m.label("rc_dispatch_ret");
    // —— 帧深 −1；CurInfo 还原 ——
    m.mov_r_sym(R::rcx, DataSym::Depth);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rcx, 0), 1);
    m.mov_r_sym(R::rcx, DataSym::CurInfo);
    m.e.mov_r(R::rbx, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rbx);
    // —— 结果写调用方 dst 槽（基址取帧存调用方 rbp——r13 已不被信任，
    //     被调方 BIG 路径 staging／rt_numscan 皆可改写）——
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_r(R::rbx, mem(R::rbp, -56));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rbx), R::rcx);
    m.e.mov_rm_r(mem(R::rbx, 0), R::rax);
    m.e.mov_rm_r(mem(R::rbx, 8), R::rdx);
    // D125：复原调用方 CurLine（被调期间归被调所有——返回即还）
    m.mov_r_sym(R::r11, DataSym::CurLine);
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.mov_rm_r(mem(R::r11, 0), R::rcx);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

// ==================== M4a：容器内核（数组/字典/下标/迭代/四内置/repr/深相等） ====================

/// rt_die_typ(rdi=前缀指针, rsi=前缀长, rdx=tag)：前缀 + 类型名 → rt_die
/// （「得到 X」族诊断的共用拼装尾——type_name 的原生同构）
/// rt_big_to_i64(rdi=BigObj*) → r11=i64、rdx=1 可收窄 / 0 越界（S5-1：位运算/字符
/// 取整——BIG 能收 i64 即受，与树/VM to_i64 同判；返回走 r11＝s5_int_val 私用
/// 协定——不触 rax，双参调用 arg0 dst=rax 得以幸存）。norm 形保证无零高位 limb
/// ⇒ n≤2 即可判；sign@0＝负标志（0 正零/1 负，M5b 约定）。叶函数；仅触
/// r11/rcx/r8/r9/rdx（rax/rbx/r12–r15 不碰）。
fn emit_big_to_i64(m: &mut Em) {
    m.label("rt_big_to_i64");
    m.e.mov_r(R::r8, mem(R::rdi, BIG_SIGN));
    m.e.mov_r(R::rcx, mem(R::rdi, BIG_N));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
    m.jcc(Cc::Be, "b2i_n");
    m.jmp("b2i_bad");
    m.label("b2i_n");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 1);
    m.jcc(Cc::Ge, "b2i_nz");
    m.e.mov_r_imm32(R::r11, 0); // n==0（零 BIG）
    m.jmp("b2i_one");
    m.label("b2i_nz");
    m.e.mov_r32_rm32(R::r11, mem(R::rdi, 16)); // limb0（清高 32）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 1);
    m.jcc(Cc::Eq, "b2i_one");
    m.e.mov_r32_rm32(R::r9, mem(R::rdi, 20)); // limb1
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r11), R::r9); // 幅值 u64
    m.label("b2i_one");
    m.e.mov_r_imm32(R::r9, 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 63); // 2^63
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), 0);
    m.jcc(Cc::Eq, "b2i_pos");
    // 负：|mag| ≤ 2^63（恰 2^63 收 MIN——neg 两补码直达）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r9);
    m.jcc(Cc::Be, "b2i_negok");
    m.jmp("b2i_bad");
    m.label("b2i_negok");
    m.e.neg_rm(OpRm::Reg(R::r11));
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.ret();
    m.label("b2i_pos");
    // 正：mag ≤ 2^63−1（mag＝2^63 超 MAX）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r9);
    m.jcc(Cc::B, "b2i_okpos");
    m.jmp("b2i_bad");
    m.label("b2i_okpos");
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.ret();
    m.label("b2i_bad");
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.ret();
}

fn emit_die_typ(m: &mut Em) {
    m.label("rt_die_typ");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // 前缀指针
    m.e.mov_r(R::r13, R::rsi); // 前缀长
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_INT as i8);
    m.jcc(Cc::Eq, "dt_num");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_FLT as i8);
    m.jcc(Cc::Eq, "dt_num");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_BIG as i8);
    m.jcc(Cc::Eq, "dt_num");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_STR as i8);
    m.jcc(Cc::Eq, "dt_str");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_BOOL as i8);
    m.jcc(Cc::Eq, "dt_bool");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_NULL as i8);
    m.jcc(Cc::Eq, "dt_null");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_ARR as i8);
    m.jcc(Cc::Eq, "dt_arr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_DICT as i8);
    m.jcc(Cc::Eq, "dt_dict");
    // FN/BUILTIN/未知 → 函数（type_name 同构）
    m.mov_r_sym(R::r14, DataSym::Static(S_T_FN));
    m.e.mov_r_imm32(R::r15, S_T_FN.len() as i32);
    m.jmp("dt_go");
    m.label("dt_num");
    m.mov_r_sym(R::r14, DataSym::Static(S_T_NUM));
    m.e.mov_r_imm32(R::r15, S_T_NUM.len() as i32);
    m.jmp("dt_go");
    m.label("dt_str");
    m.mov_r_sym(R::r14, DataSym::Static(S_T_STR));
    m.e.mov_r_imm32(R::r15, S_T_STR.len() as i32);
    m.jmp("dt_go");
    m.label("dt_bool");
    m.mov_r_sym(R::r14, DataSym::Static(S_T_BOOL));
    m.e.mov_r_imm32(R::r15, S_T_BOOL.len() as i32);
    m.jmp("dt_go");
    m.label("dt_null");
    m.mov_r_sym(R::r14, DataSym::Static(S_NULL));
    m.e.mov_r_imm32(R::r15, S_NULL.len() as i32);
    m.jmp("dt_go");
    m.label("dt_arr");
    m.mov_r_sym(R::r14, DataSym::Static(S_T_ARR));
    m.e.mov_r_imm32(R::r15, S_T_ARR.len() as i32);
    m.jmp("dt_go");
    m.label("dt_dict");
    m.mov_r_sym(R::r14, DataSym::Static(S_T_DICT));
    m.e.mov_r_imm32(R::r15, S_T_DICT.len() as i32);
    m.label("dt_go");
    m.e.mov_r(R::rdi, R::r13);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r15);
    m.call("rt_str_new");
    m.e.mov_r(R::rcx, R::rax); // 游标
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, R::r12);
    m.e.mov_r(R::rdx, R::r13);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r13);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, R::r14);
    m.e.mov_r(R::rdx, R::r15);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r15); // rcx = 尾后
    m.e.mov_r(R::rsi, R::r13);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r15); // rsi = 总长 = 前缀 + 名
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdi), R::rsi); // rdi = 头 = 尾 − 总长（M4-12：原式算反）
    m.call("rt_die");
}

/// 通用 itoa 段拼装（rdi=数 → 追加到 r15 游标处；草稿区 [rbp-64] 排他尾向下写）
fn emit_typ_itoa(m: &mut Em) {
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -64));
    m.call("rt_int_to_buf");
    m.e.mov_r(R::r9, R::rax); // len——rt_memcpy 不碰 r9
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -64));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::rax);
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r9);
}

/// 静态段拼装（rsi=Static 符号, rdx=长 → 追加到 r15 游标处）
fn emit_typ_piece(m: &mut Em, s: &'static str) {
    m.e.mov_r(R::rdi, R::r15);
    m.mov_r_sym(R::rsi, DataSym::Static(s));
    m.e.mov_r_imm32(R::rdx, s.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::r10, s.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
}

/// rt_die_ix(rdi=i, rsi=len)：「数组下标越界：{i}（长度 {len}）」动态拼装（vm norm_index 文案逐字）
/// rt_die_pair(rdi=前缀, rsi=前缀长, rdx=tagA, rcx=tagB, r8=后缀, r9=后缀长)
/// → 「前缀 + 名(A) + " 与 " + 名(B) + 后缀」 → rt_die（ops.rs 二元类型文案族：
/// 「- 只能用于数（X 与 Y）」「+ 不能连接 X 与 Y——…」「X 与 Y 不能比大小」）。
/// 严查新增（2026-10-28）：cgen 静态短文案与 VM 动态「得到/与」文案三端不同文的
/// 清偿——typ 全表选择链与 rt_die_typ 同构（S5-2 教训：选择链即文档，逐 tag 对表）。
/// 帧设计按 M9b-3 防御式房规：槽位全 rbp 负偏移、帧深富余、跨调用持值一律槽位。
fn emit_die_pair(m: &mut Em) {
    m.label("rt_die_pair");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 112);
    // 槽：-48 pre -56 prelen -64 A ptr -72 A len -80 B ptr -88 B len -96 suf -104 suflen
    m.e.mov_rm_r(mem(R::rbp, -48), R::rdi);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rsi);
    m.e.mov_rm_r(mem(R::rbp, -96), R::r8);
    m.e.mov_rm_r(mem(R::rbp, -104), R::r9);
    typ_sel(m, R::rdx, -64, -72, "dp");
    typ_sel(m, R::rcx, -80, -88, "dq");
    // 总长 = pre + A + " 与 "(5) + B + suf
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -72));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rax), S_AND.len() as i32);
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -88));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_str_new");
    m.e.mov_r(R::rcx, R::rax); // 游标（bytes 头）
                               // pre
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, mem(R::rbp, -48));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::rbp, -56));
    // 名(A)
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, mem(R::rbp, -64));
    m.e.mov_r(R::rdx, mem(R::rbp, -72));
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::rbp, -72));
    // " 与 "
    m.e.mov_r(R::rdi, R::rcx);
    m.mov_r_sym(R::rsi, DataSym::Static(S_AND));
    m.e.mov_r_imm32(R::rdx, S_AND.len() as i32);
    m.call("rt_memcpy");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rcx), S_AND.len() as i32);
    // 名(B)
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, mem(R::rbp, -80));
    m.e.mov_r(R::rdx, mem(R::rbp, -88));
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::rbp, -88));
    // 后缀
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, mem(R::rbp, -96));
    m.e.mov_r(R::rdx, mem(R::rbp, -104));
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::rbp, -104)); // 尾（头＝尾−总长的前提）
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Add, R::rsi, mem(R::rbp, -72));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsi), S_AND.len() as i32);
    m.e.alu_r_rm(AluOp::Add, R::rsi, mem(R::rbp, -88));
    m.e.alu_r_rm(AluOp::Add, R::rsi, mem(R::rbp, -104)); // 总长
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_r_rm(AluOp::Sub, R::rdi, OpRm::Reg(R::rsi)); // 头 = 尾 − 总长
    m.call("rt_die");
}

/// rt_die_suf(rdi=前缀, rsi=前缀长, rdx=tag, rcx=后缀, r8=后缀长)
/// → 「前缀 + 名(tag) + 后缀」 → rt_die（ops::as_bool 族：
/// 「…（得到 X）——你是不是想写 长度(x) > 0？」——与 rt_die_typ 的差别仅在尾缀）
fn emit_die_suf(m: &mut Em) {
    m.label("rt_die_suf");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 112);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rdi);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rsi);
    m.e.mov_rm_r(mem(R::rbp, -80), R::rcx);
    m.e.mov_rm_r(mem(R::rbp, -88), R::r8);
    typ_sel(m, R::rdx, -64, -72, "ds");
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -72));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -88));
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_str_new");
    m.e.mov_r(R::rcx, R::rax);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, mem(R::rbp, -48));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::rbp, -56));
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, mem(R::rbp, -64));
    m.e.mov_r(R::rdx, mem(R::rbp, -72));
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::rbp, -72));
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, mem(R::rbp, -80));
    m.e.mov_r(R::rdx, mem(R::rbp, -88));
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::rbp, -88)); // 尾（头＝尾−总长的前提）
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Add, R::rsi, mem(R::rbp, -72));
    m.e.alu_r_rm(AluOp::Add, R::rsi, mem(R::rbp, -88));
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_r_rm(AluOp::Sub, R::rdi, OpRm::Reg(R::rsi));
    m.call("rt_die");
}

/// 类型名选择链（emit 内联辅助）：tag 寄存器 → 名指针/长存 [rbp+p]/[rbp+l]
/// （rt_die_typ 同表同构——数/文字/真假值/空/数组/字典/函数；FN/未知 → 函数）
fn typ_sel(m: &mut Em, tag: R, pslot: i32, lslot: i32, site: &str) {
    let table: [(u64, &'static str); 8] = [
        (TAG_INT, S_T_NUM),
        (TAG_FLT, S_T_NUM),
        (TAG_BIG, S_T_NUM),
        (TAG_STR, S_T_STR),
        (TAG_BOOL, S_T_BOOL),
        (TAG_NULL, S_NULL),
        (TAG_ARR, S_T_ARR),
        (TAG_DICT, S_T_DICT),
    ];
    for (i, (t, _)) in table.iter().enumerate() {
        m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(tag), *t as i8);
        m.jcc(Cc::Eq, &format!("ts{}_{}", site, i));
    }
    // 默认：FN/未知 → 函数（type_name 同构）
    m.mov_r_sym(R::r14, DataSym::Static(S_T_FN));
    m.e.mov_r_imm32(R::r15, S_T_FN.len() as i32);
    m.e.mov_rm_r(mem(R::rbp, pslot), R::r14);
    m.e.mov_rm_r(mem(R::rbp, lslot), R::r15);
    m.jmp(&format!("ts{}_end", site));
    for (i, (_, s)) in table.iter().enumerate() {
        m.label(&format!("ts{}_{}", site, i));
        m.mov_r_sym(R::r14, DataSym::Static(s));
        m.e.mov_r_imm32(R::r15, s.len() as i32);
        m.e.mov_rm_r(mem(R::rbp, pslot), R::r14);
        m.e.mov_rm_r(mem(R::rbp, lslot), R::r15);
        m.jmp(&format!("ts{}_end", site));
    }
    m.label(&format!("ts{}_end", site));
}

fn emit_die_ix(m: &mut Em) {
    m.label("rt_die_ix");
    emit_code(m, "下标越界"); // D107：合成器入口装码
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 64);
    m.e.mov_r(R::r12, R::rdi); // i
    m.e.mov_r(R::r13, R::rsi); // len
    m.e.mov_r_imm32(
        R::rdi,
        IX_A.len() as i32 + 21 + IX_B.len() as i32 + 21 + IX_C.len() as i32,
    );
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 游标
    m.e.mov_r(R::r14, R::rax); // 头
    emit_typ_piece(m, IX_A);
    m.e.mov_r(R::rdi, R::r12);
    emit_typ_itoa(m);
    emit_typ_piece(m, IX_B);
    m.e.mov_r(R::rdi, R::r13);
    emit_typ_itoa(m);
    emit_typ_piece(m, IX_C);
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r14);
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_die");
    // D326：BIG 收不得时不再先卷成 i64::MAX 再交给 rt_die_ix——保留 BigObj*
    // 原值，十进制现转后拼进同一句文案。rdi=BigObj*, rsi=len。
    m.label("rt_die_ix_big");
    emit_code(m, "下标越界");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 64);
    m.e.mov_r(R::r13, R::rsi); // len
    m.call("rt_big_to_str"); // rdi=BigObj* → rax=StrObj*
    m.e.mov_r(R::rbx, mem(R::rax, 8)); // big 十进制长
    m.e.lea_r_m(R::r12, Mem::disp(R::rax, 16)); // big 十进制 bytes
    m.e.mov_r_imm32(R::rdi, IX_A.len() as i32);
    m.e.alu_r_rm(AluOp::Add, R::rdi, OpRm::Reg(R::rbx));
    m.e.alu_rm_imm32(
        AluOp::Add,
        OpRm::Reg(R::rdi),
        (IX_B.len() + 21 + IX_C.len()) as i32,
    );
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 游标
    m.e.mov_r(R::r14, R::rax); // 头
    emit_typ_piece(m, IX_A);
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, R::r12);
    m.e.mov_r(R::rdx, R::rbx);
    m.call("rt_memcpy");
    m.e.alu_r_rm(AluOp::Add, R::r15, OpRm::Reg(R::rbx));
    emit_typ_piece(m, IX_B);
    m.e.mov_r(R::rdi, R::r13);
    emit_typ_itoa(m);
    emit_typ_piece(m, IX_C);
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r14);
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_die");
}

/// rt_die_dkey(rdi=StrObj*)：「字典没有键：{k}」动态拼装（键字节原样）
fn emit_die_dkey(m: &mut Em) {
    m.label("rt_die_dkey");
    emit_code(m, "键缺失"); // D107：合成器入口装码
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // StrObj*
    m.e.mov_r(R::r13, mem(R::r12, 8)); // 键长
    m.e.mov_r_imm32(R::rdi, DKEY_A.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r13);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 游标
    m.e.mov_r(R::r14, R::rax); // 头
    m.e.mov_r(R::rdi, R::r15);
    m.mov_r_sym(R::rsi, DataSym::Static(DKEY_A));
    m.e.mov_r_imm32(R::rdx, DKEY_A.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::r10, DKEY_A.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
    m.e.mov_r(R::rdi, R::r15);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r12, 16));
    m.e.mov_r(R::rdx, R::r13);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r13);
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r14);
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_die");
}

/// rt_env_find(rdi=名 bytes*, rsi=名长) → rax=值 bytes*, rdx=值长；缺名 0/0。
/// 查 _start 捕获的 envp 链（System V ABI：argc→argv[]→NULL→envp[]→NULL）——
/// 逐项前缀匹配「名=」（字节双游标推进；字节读先清零再装——mov_r8_rm8 不清
/// 高位，M4-18 同律）；值长扫 NUL。只 clobber rax/rcx/rdx/rsi/rdi/r10/r11/rbx。
fn emit_env_find(m: &mut Em) {
    m.label("rt_env_find");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.mov_r(R::r12, R::rdi); // 名 bytes*
    m.e.mov_r(R::r13, R::rsi); // 名长
    // 两步装：r10＝槽址 → r15＝槽内链基值（mov_r_sym 装的是地址——穿读一步
    // 不可省，否则 +8 步进踩 bss 邻槽——真机探针实锤）
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::r15, mem(R::r10, 0));
    m.label("ef_next");
    m.e.mov_r(R::rcx, mem(R::r15, 0)); // entry ptr
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 8);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "ef_miss");
    m.e.mov_r(R::rdi, R::r12); // 名游标
    m.e.mov_r(R::rsi, R::r13); // 余数
    m.label("ef_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rsi), R::rsi);
    m.jcc(Cc::Eq, "ef_sep");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0)); // entry 字节
    m.e.alu_r_rm(AluOp::Xor, R::rbx, OpRm::Reg(R::rbx));
    m.e.mov_r8_rm8(R::rbx, mem(R::rdi, 0)); // 名字节
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rbx);
    m.jcc(Cc::Ne, "ef_next");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 1);
    m.jmp("ef_cmp");
    m.label("ef_sep");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0)); // 名后一字节
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61); // '='
    m.jcc(Cc::Ne, "ef_next");
    m.e.mov_r(R::r14, R::rcx); // 值头
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 1);
    m.e.mov_r(R::rdx, R::r14); // 值游标
    m.e.mov_r_imm32(R::rsi, 0); // 值长
    m.label("ef_vl");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdx, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "ef_hit");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.jmp("ef_vl");
    m.label("ef_hit");
    m.e.mov_r(R::rax, R::r14);
    m.e.mov_r(R::rdx, R::rsi);
    m.jmp("ef_out");
    m.label("ef_miss");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.label("ef_out");
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_env_slot(rdi=名 bytes*, rsi=名长) → rax=槽址（链中该指针的地址）／0=缺名。
/// 与 rt_env_find 同匹配规则（名逐字节＋'='），但交槽址——D200 设/删写面用。
/// 只 clobber rax/rcx/rsi/rdi/r10/r11/rbx。
fn emit_env_slot(m: &mut Em) {
    m.label("rt_env_slot");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.mov_r(R::r12, R::rdi); // 名 bytes*
    m.e.mov_r(R::r13, R::rsi); // 名长
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::r15, mem(R::r10, 0)); // 链基值（两步装——同 rt_env_find）
    m.label("es_next");
    m.e.mov_r(R::rcx, mem(R::r15, 0)); // entry ptr
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 8);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "es_miss");
    m.e.mov_r(R::rdi, R::r12); // 名游标
    m.e.mov_r(R::rsi, R::r13); // 余数
    m.label("es_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rsi), R::rsi);
    m.jcc(Cc::Eq, "es_sep");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0)); // entry 字节
    m.e.alu_r_rm(AluOp::Xor, R::rbx, OpRm::Reg(R::rbx));
    m.e.mov_r8_rm8(R::rbx, mem(R::rdi, 0)); // 名字节
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rbx);
    m.jcc(Cc::Ne, "es_next");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 1);
    m.jmp("es_cmp");
    m.label("es_sep");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0)); // 名后一字节
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61); // '='
    m.jcc(Cc::Ne, "es_next");
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, -8)); // 槽址＝当前项指针地址
    m.jmp("es_out");
    m.label("es_miss");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.label("es_out");
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_die_envmiss(rdi=名 StrObj*)：「环境变量不存在：{名}」动态拼装（名字节原样；
/// 码=键缺失——与字典缺键 W01 同构；emit_die_dkey 同构转录——文案按站点）
fn emit_die_envmiss(m: &mut Em) {
    m.label("rt_die_envmiss");
    emit_code(m, "键缺失"); // D107：合成器入口装码
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // 名 StrObj*
    m.e.mov_r(R::r13, mem(R::r12, 8)); // 名长
    m.e.mov_r_imm32(R::rdi, EV_A.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r13);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 游标
    m.e.mov_r(R::r14, R::rax); // 头
    m.e.mov_r(R::rdi, R::r15);
    m.mov_r_sym(R::rsi, DataSym::Static(EV_A));
    m.e.mov_r_imm32(R::rdx, EV_A.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::r10, EV_A.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
    m.e.mov_r(R::rdi, R::r15);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r12, 16));
    m.e.mov_r(R::rdx, R::r13);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r13);
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r14);
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_die");
}

/// rt_die_seg(rdi=a, rsi=b, rdx=n)：「段 越界：{a}..{b}（长度 {n}）」动态拼装（builtins.rs 逐字）
fn emit_die_seg(m: &mut Em) {
    m.label("rt_die_seg");
    emit_code(m, "段越界"); // D107：合成器入口装码
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 64);
    m.e.mov_r(R::r12, R::rdi); // a
    m.e.mov_r(R::r13, R::rsi); // b
    m.e.mov_rm_r(mem(R::rbp, -96), R::rdx); // n 落槽（itoa 草稿区 [rbp-84..-64] 之下）
    m.e.mov_r_imm32(
        R::rdi,
        SEG_A.len() as i32
            + 21
            + SEG_MID.len() as i32
            + 21
            + SEG_B.len() as i32
            + 21
            + SEG_C.len() as i32,
    );
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 游标
    m.e.mov_r(R::r14, R::rax); // 头
    emit_typ_piece(m, SEG_A);
    m.e.mov_r(R::rdi, R::r12);
    emit_typ_itoa(m);
    emit_typ_piece(m, SEG_MID);
    m.e.mov_r(R::rdi, R::r13);
    emit_typ_itoa(m);
    emit_typ_piece(m, SEG_B);
    m.e.mov_r(R::rdi, mem(R::rbp, -96));
    emit_typ_itoa(m);
    emit_typ_piece(m, SEG_C);
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r14);
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_die");
}

/// rt_die_ae(rdi=&左 Val*, rsi=&右 Val*, rdx=msg StrObj*|0)——「断言失败：左=X 右=Y[；msg]」
/// 动态拼装（D130；两段法 repr nested=1——文字带引号与容器内同形；Rust assert_eq!
/// left/right 同工，多行值单行嵌入为已记账边界）
fn emit_die_ae(m: &mut Em) {
    m.label("rt_die_ae");
    emit_code(m, "断言失败"); // D107 合成器入口装码
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    m.e.mov_r(R::r12, R::rdi); // &左
    m.e.mov_r(R::r13, R::rsi); // &右
    m.e.mov_rm_r(mem(R::rbp, -48), R::rdx); // msg|0
    m.e.mov_r_imm32(R::r15, (AE_A.len() + AE_MID.len()) as i32);
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r_imm32(R::rsi, 1);
    m.call("rt_repr_len");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::rax);
    m.e.mov_r(R::rdi, R::r13);
    m.e.mov_r_imm32(R::rsi, 1);
    m.call("rt_repr_len");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "dae_go");
    m.e.mov_r(R::r10, mem(R::rax, 8)); // msg 字节长
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::r15), AE_SEMI.len() as i32);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
    m.label("dae_go");
    m.e.mov_r(R::rdi, R::r15);
    m.call("rt_str_new");
    m.e.mov_r(R::r14, R::rax); // 头＝游标（bytes）
    m.e.mov_r(R::r15, R::rax);
    emit_typ_piece(m, AE_A);
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r_imm32(R::rdx, 1);
    m.call("rt_repr_app");
    m.e.mov_r(R::r15, R::rax);
    emit_typ_piece(m, AE_MID);
    m.e.mov_r(R::rdi, R::r13);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r_imm32(R::rdx, 1);
    m.call("rt_repr_app");
    m.e.mov_r(R::r15, R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "dae_fin");
    emit_typ_piece(m, AE_SEMI);
    m.e.mov_r(R::rax, mem(R::rbp, -48)); // emit_typ_piece 内 rt_memcpy 摧 rax——重装
    m.e.mov_r(R::rdi, R::r15);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rax, 16));
    m.e.mov_r(R::rdx, mem(R::rax, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -48)); // rt_memcpy 摧 rax——尾长重取
    m.e.mov_r(R::r10, mem(R::rax, 8));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::r10);
    m.label("dae_fin");
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r14);
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_die");
}

/// rt_cp_count(rdi=StrObj*) → rax=码点数（UTF-8 前导字节计数——chars().count 语义）
fn emit_cp_count(m: &mut Em) {
    m.label("rt_cp_count");
    m.e.mov_r(R::r10, mem(R::rdi, 8)); // 字节长
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 16); // rdi = bytes
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9)); // 计数
    m.label("cc_lp");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "cc_dn");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x80);
    m.jcc(Cc::Eq, "cc_cont"); // 续字节（10xxxxxx）不计数
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.label("cc_cont");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("cc_lp");
    m.label("cc_dn");
    m.e.mov_r(R::rax, R::r9);
    m.e.ret();
}

/// rt_cp_step(rdi=字节指针, rsi=剩余字节) → rax=步进后指针, rdx=步进后剩余, rcx=本码点字节长
fn emit_cp_step(m: &mut Em) {
    m.label("rt_cp_step");
    m.e.mov_r(R::rax, R::rdi);
    m.e.mov_r(R::rdx, R::rsi);
    m.e.mov_r_imm32(R::r8, 1); // 码点字节长
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1); // 越过前导字节
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1);
    m.label("cps_lp");
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "cps_dn");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::Ne, "cps_dn");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("cps_lp");
    m.label("cps_dn");
    m.e.mov_r(R::rcx, R::r8);
    m.e.ret();
}

/// rt_utf8_ok(rdi=ptr, rsi=len) → rax=1 严格 UTF-8 / 0 非法（D090）
/// 覆盖过长编码/代理区/超范围；保留 r8/r9（调用方的缓冲/长度）
fn emit_utf8_ok(m: &mut Em) {
    m.label("rt_utf8_ok");
    m.e.push_r(R::r8);
    m.e.push_r(R::r9);
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // i=0
    m.label("u8_loop");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::rsi);
    m.jcc(Cc::Ae, "u8_ok");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0)); // b
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::B, "u8_ascii");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xC2);
    m.jcc(Cc::B, "u8_bad");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xE0);
    m.jcc(Cc::B, "u8_two");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xF0);
    m.jcc(Cc::B, "u8_three");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xF5);
    m.jcc(Cc::B, "u8_four");
    m.jmp("u8_bad");
    m.label("u8_ascii");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("u8_loop");
    m.label("u8_two");
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::r11, 0x80);
    m.e.mov_r_imm32(R::r8, 0xBF);
    m.jmp("u8_cont");
    m.label("u8_three");
    m.e.mov_r_imm32(R::rdx, 2);
    m.e.mov_r_imm32(R::r11, 0x80);
    m.e.mov_r_imm32(R::r8, 0xBF);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xE0);
    m.jcc(Cc::Ne, "u8_t_ed");
    m.e.mov_r_imm32(R::r11, 0xA0);
    m.jmp("u8_cont");
    m.label("u8_t_ed");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xED);
    m.jcc(Cc::Ne, "u8_cont");
    m.e.mov_r_imm32(R::r8, 0x9F);
    m.jmp("u8_cont");
    m.label("u8_four");
    m.e.mov_r_imm32(R::rdx, 3);
    m.e.mov_r_imm32(R::r11, 0x80);
    m.e.mov_r_imm32(R::r8, 0xBF);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xF0);
    m.jcc(Cc::Ne, "u8_f_f4");
    m.e.mov_r_imm32(R::r11, 0x90);
    m.jmp("u8_cont");
    m.label("u8_f_f4");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xF4);
    m.jcc(Cc::Ne, "u8_cont");
    m.e.mov_r_imm32(R::r8, 0x8F);
    m.jmp("u8_cont");
    m.label("u8_cont");
    m.e.mov_r(R::rax, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rdx);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rsi);
    m.jcc(Cc::Ae, "u8_bad"); // 续位不全
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r11);
    m.jcc(Cc::B, "u8_bad");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r8);
    m.jcc(Cc::A, "u8_bad");
    m.e.mov_r_imm32(R::r9, 2);
    m.label("u8_k");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::rdx);
    m.jcc(Cc::A, "u8_adv");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r9);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::B, "u8_bad");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0xBF);
    m.jcc(Cc::A, "u8_bad");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.jmp("u8_k");
    m.label("u8_adv");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("u8_loop");
    m.label("u8_ok");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.pop_r(R::r9);
    m.e.pop_r(R::r8);
    m.e.ret();
    m.label("u8_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.pop_r(R::r9);
    m.e.pop_r(R::r8);
    m.e.ret();
}

/// rt_arr_new(rdi=count, rsi=src Vals*) → rax=ArrObj*（元素独立块；头指针永驻——别名 D043）
/// rt_memfind(rdi=hay ptr, rsi=hay len, rdx=ned ptr, rcx=ned len, r8=from) → rax
/// ＝首个命中的绝对字节偏移（≥from）或 u64 −1（M9b：查找/切分/替换 共用扫描步）。
/// 字节级左扫：UTF-8 续字节（0x80–0xBF）不等于任何码点首字节 ⇒ 命中只可能始于
/// 码点起点，字节步进安全。ned/nlen 入栈腾出 cl（字节寄存器仅 a/c/d/b——
/// encode.rs 房规）；叶函数：clobber rax,rcx,rdx,r9–r11，r8 原样。
fn emit_memfind(m: &mut Em) {
    m.label("rt_memfind");
    m.e.push_r(R::rcx); // nlen（rsp+8）
    m.e.push_r(R::rdx); // ned（rsp+0）
    m.e.mov_r(R::rcx, mem(R::rsp, 8));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "mf_lp");
    m.e.mov_r(R::rax, R::r8); // 空针 → 返 from
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.ret();
    m.label("mf_lp");
    m.e.mov_r(R::r9, R::r8); // o = from
    m.label("mf_top");
    m.e.mov_r(R::rax, R::r9);
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rsp, 8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rsi);
    m.jcc(Cc::A, "mf_nf"); // o+nlen > hlen → 再无可能
    m.e.mov_r(R::r11, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r9); // hay+o
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // j
    m.label("mf_in");
    m.e.alu_r_rm(AluOp::Cmp, R::r10, mem(R::rsp, 8));
    m.jcc(Cc::Ae, "mf_hit");
    m.e.mov_r(R::rax, R::r11);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx)); // rdx 已压栈存 ned——此处空闲
    m.e.mov_r8_rm8(R::rdx, mem(R::rax, 0)); // hay[o+j] → rdx（先清——8A 只写低 8 位）
    m.e.mov_r(R::rax, mem(R::rsp, 0));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0)); // ned[j] → rcx
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::rcx);
    m.jcc(Cc::Ne, "mf_adv");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("mf_in");
    m.label("mf_hit");
    m.e.mov_r(R::rax, R::r11);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rdi); // 绝对偏移
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.ret();
    m.label("mf_adv");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.jmp("mf_top");
    m.label("mf_nf");
    m.e.mov_r_imm64(R::rax, 0xFFFF_FFFF_FFFF_FFFF);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.ret();
}

/// rt_cp_count_n(rdi=ptr, rsi=len) → rax＝[ptr,ptr+len) 的码点数（M9b：查找
/// 的码点下标＝命中前缀码点数）。续字节（&0xC0==0x80）不计数。叶函数。
fn emit_cp_count_n(m: &mut Em) {
    m.label("rt_cp_count_n");
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9)); // 计数
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // i
    m.label("ccn_lp");
    m.e.alu_rm_r(AluOp::Cmp, R::r10, R::rsi);
    m.jcc(Cc::Ae, "ccn_dn");
    m.e.mov_r(R::r11, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0)); // 字节 → rax（先清——8A 房规）
    m.e.mov_r(R::r11, R::rax);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::r11), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r11), 0x80);
    m.jcc(Cc::Eq, "ccn_sk");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.label("ccn_sk");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("ccn_lp");
    m.label("ccn_dn");
    m.e.mov_r(R::rax, R::r9);
    m.e.ret();
}

/// rt_isws(rax=字节) → rax＝1/0（去空白 的 ASCII 空白全集：空格/横表/换行/
/// 回车/换页——char::is_ascii_whitespace 同集，竖表与 Unicode 空白不在内）。
/// 字节经 rax 传入（字节寄存器房规——调用方 mov_r8_rm8(rax) 零扩展即净）。
fn emit_isws(m: &mut Em) {
    m.label("rt_isws");
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x20);
    m.jcc(Cc::Eq, "iw_1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x09);
    m.jcc(Cc::Eq, "iw_1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0A);
    m.jcc(Cc::Eq, "iw_1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0D);
    m.jcc(Cc::Eq, "iw_1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0C);
    m.jcc(Cc::Eq, "iw_1");
    m.e.mov_r(R::rax, R::r9);
    m.e.ret();
    m.label("iw_1");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
}

/// rt_numscan(rdi=串 ptr, rsi=len, rdx=out 7 槽) → rax=0 成功 / 1 畸形
/// （M9b-2：文转数 的语法扫描——词法器 read_number 同规则＋前导符号；ASCII 域）。
/// out[+0]=kind(0 整数/1 浮点) [ +8]=neg [ +16]=数字串 ptr（bump，下划线已剥）
/// [+24]=数字数 [+32]=小数位 [+40]=指数字数 [+48]=指数值（饱和 ±1e9）。
/// 数字部允许下划线仅数字之间（D027）；小数点后须有数字；'e'/'E' 后须有数字
/// （词法器回退态在全文解析下＝尾随垃圾）。字节载入先清寄存器（8A 房规——M9b-1）。
/// clobber rax,rcx,r8–r11,r13,r15；rdi/rsi/rdx 只读。扫描环内零调用——寄存器全活。
fn emit_numscan(m: &mut Em) {
    m.label("rt_numscan");
    m.e.push_r(R::rdx); // out
    m.e.push_r(R::rsi); // len
    m.e.push_r(R::rdi); // 串 ptr（rdi 即将被 rt_str_new 的参数覆盖）
    m.e.mov_r(R::rdi, R::rsi);
    m.call("rt_str_new"); // rax = 数字缓冲（≤len 字节）
    m.e.pop_r(R::rdi); // 串 ptr
    m.e.pop_r(R::rsi); // len
    m.e.pop_r(R::rdx); // out
    m.e.mov_rm_r(mem(R::rdx, 16), R::rax);
    m.e.mov_r(R::r9, R::rax); // 缓冲
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8)); // i
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // cnt
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11)); // neg
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rdx, 0), R::rax); // kind
    m.e.mov_rm_r(mem(R::rdx, 32), R::rax); // frac
    m.e.mov_rm_r(mem(R::rdx, 40), R::rax); // expcnt
    m.e.mov_rm_r(mem(R::rdx, 48), R::rax); // exp
                                           // —— 前导符号 ——
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ae, "ns_sd");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x2D);
    m.jcc(Cc::Ne, "ns_sp");
    m.e.mov_r_imm32(R::r11, 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("ns_sd");
    m.label("ns_sp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x2B);
    m.jcc(Cc::Ne, "ns_sd");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.label("ns_sd");
    m.e.mov_rm_r(mem(R::rdx, 8), R::r11); // neg
                                          // —— 整数部（下划线仅数字之间）——
    m.label("ns_int");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ae, "ns_iend");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x30);
    m.jcc(Cc::B, "ns_und");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x39);
    m.jcc(Cc::A, "ns_und");
    m.e.mov_r(R::rax, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm8_r8(mem(R::rax, 0), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("ns_int");
    m.label("ns_und");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x5F);
    m.jcc(Cc::Ne, "ns_iend");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "ns_iend"); // 前须数字
    m.e.mov_r(R::rax, R::r8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rsi);
    m.jcc(Cc::Ae, "ns_iend"); // 后须存在
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x30);
    m.jcc(Cc::B, "ns_iend"); // 后须数字
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x39);
    m.jcc(Cc::A, "ns_iend");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1); // 只越过下划线
    m.jmp("ns_int");
    m.label("ns_iend");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "ns_fail"); // 整数部须 ≥1 位
                              // —— 小数点（后须数字；小数部仅数字——词法器同规则）——
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ae, "ns_exp0");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x2E);
    m.jcc(Cc::Ne, "ns_exp0");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rdx, 0), R::rax); // kind=float
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.label("ns_frac");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ae, "ns_fr1");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x30);
    m.jcc(Cc::B, "ns_fr1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x39);
    m.jcc(Cc::A, "ns_fr1");
    m.e.mov_r(R::rax, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm8_r8(mem(R::rax, 0), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rdx, 32), 1);
    m.jmp("ns_frac");
    m.label("ns_fr1");
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rdx, 32), 0);
    m.jcc(Cc::Eq, "ns_fail"); // 点后须 ≥1 位小数
                              // —— 指数（e/E＋符号?＋数字；无数字＝畸形）——
    m.label("ns_exp0");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ae, "ns_tail");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x65);
    m.jcc(Cc::Eq, "ns_e");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x45);
    m.jcc(Cc::Ne, "ns_tail");
    m.label("ns_e");
    m.e.alu_r_rm(AluOp::Xor, R::r15, OpRm::Reg(R::r15)); // 指数累加器清零（外部审查实锤：r15 此前无初始化——ns_ed 环以传入垃圾为种子；入环全路径必经 ns_e）
    m.e.mov_r_imm32(R::rax, 1);
    m.e.mov_rm_r(mem(R::rdx, 0), R::rax); // kind=float
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11)); // esign（neg 已存 out[1]）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ae, "ns_ed_end");
    m.e.mov_r(R::rax, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x2B);
    m.jcc(Cc::Eq, "ns_es");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x2D);
    m.jcc(Cc::Ne, "ns_ed");
    m.e.mov_r_imm32(R::r11, 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("ns_ed");
    m.label("ns_es");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    // 指数数字累加（r15＝acc，饱和 1e9——值域由浮点结果裁定；字节载入 rax 先清）
    m.label("ns_ed");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ae, "ns_ed_end");
    m.e.mov_r(R::rcx, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x30);
    m.jcc(Cc::B, "ns_ed_end");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x39);
    m.jcc(Cc::A, "ns_ed_end");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r15), 100000000);
    m.jcc(Cc::Ae, "ns_ed_skip");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 0x30); // ASCII→数字（M9b-3 哨兵实锤：曾漏减，指数漂移 48+）
    m.e.mov_r_imm32(R::r13, 10);
    m.e.mov_r(R::rcx, R::r15);
    m.e.imul_r_rm(R::rcx, OpRm::Reg(R::r13));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_r(R::r15, R::rcx);
    m.label("ns_ed_skip");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rdx, 40), 1);
    m.jmp("ns_ed");
    m.label("ns_ed_end");
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rdx, 40), 0);
    m.jcc(Cc::Eq, "ns_fail"); // 'e' 后须有数字
    m.e.test_rm_r(OpRm::Reg(R::r11), R::r11);
    m.jcc(Cc::Eq, "ns_ed_pos");
    m.e.neg_rm(OpRm::Reg(R::r15));
    m.label("ns_ed_pos");
    m.e.mov_rm_r(mem(R::rdx, 48), R::r15); // exp
                                           // —— 尾：全文须吃尽 ——
    m.label("ns_tail");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rsi);
    m.jcc(Cc::Ne, "ns_fail");
    m.e.mov_rm_r(mem(R::rdx, 24), R::r10); // cnt
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.ret();
    m.label("ns_fail");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
}

fn emit_arr_new(m: &mut Em) {
    m.label("rt_arr_new");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // count
    m.e.mov_r(R::r13, R::rsi); // src
    m.e.mov_r(R::rdi, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "an");
    m.e.mov_r(R::r14, R::rax); // 元素块
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Eq, "an_skip");
    // 逐元素降序拷贝：寄存器槽随编号降址——elem i 源 = [r13 − 16*i]（dst 升序稠密）
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("an_cp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::r12);
    m.jcc(Cc::Ae, "an_skip");
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r9, R::r13);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r9), R::rax); // 源 Val*
    m.e.mov_r(R::rdx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rax); // 目标槽
    m.e.mov_r(R::rcx, mem(R::r9, 0));
    m.e.mov_rm_r(mem(R::rdx, 0), R::rcx);
    m.e.mov_r(R::rcx, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::rdx, 8), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("an_cp");
    m.label("an_skip");
    m.e.mov_r_imm32(R::rdi, 32);
    bump_block(m, "anh");
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx); // rc
    m.e.mov_rm_r(mem(R::rax, ARR_LEN), R::r12);
    m.e.mov_rm_r(mem(R::rax, ARR_CAP), R::r12);
    m.e.mov_rm_r(mem(R::rax, ARR_ELEMS), R::r14);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_arr_push(rdi=ArrObj*, rsi=Val*)：len<cap 原位写；否则 cap×2 新块整体拷贝（头指针永驻）
fn emit_arr_push(m: &mut Em) {
    m.label("rt_arr_push");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // obj
    m.e.mov_r(R::r13, R::rsi); // val*
    m.e.mov_r(R::r14, mem(R::r12, ARR_LEN));
    m.e.alu_r_rm(AluOp::Cmp, R::r14, mem(R::r12, ARR_CAP));
    m.jcc(Cc::B, "ap_write");
    // 增长：cap==0 起 4，否则 ×2（旧块留置——台账 D044）
    m.e.mov_r(R::r15, mem(R::r12, ARR_CAP));
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Ne, "ap_g1");
    m.e.mov_r_imm32(R::r15, 4);
    m.jmp("ap_g2");
    m.label("ap_g1");
    m.e.shl_rm_imm8(OpRm::Reg(R::r15), 1);
    m.label("ap_g2");
    m.e.mov_r(R::rdi, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "ap");
    m.e.mov_r(R::rcx, R::rax); // 新块
    m.e.mov_r(R::rsi, mem(R::r12, ARR_ELEMS)); // 旧块
    m.e.mov_r(R::rdx, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 4);
    m.e.mov_rm_r(mem(R::r12, ARR_ELEMS), R::rcx);
    m.e.mov_rm_r(mem(R::r12, ARR_CAP), R::r15);
    m.e.mov_r(R::rdi, R::rcx);
    m.call("rt_memcpy");
    m.label("ap_write");
    m.e.mov_r(R::r10, mem(R::r12, ARR_ELEMS));
    m.e.mov_r(R::rcx, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rcx);
    copy_val(m, R::r10, 0, R::r13, 0);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::r12, ARR_LEN), 1);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_arr_pop(rdi=ArrObj*) → rax=tag, rdx=pay（空 → die MSG_POP_EMPTY——不静默）
fn emit_arr_pop(m: &mut Em) {
    m.label("rt_arr_pop");
    m.e.mov_r(R::rcx, mem(R::rdi, ARR_LEN));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "pp_ok");
    die_static(m, MSG_POP_EMPTY);
    m.label("pp_ok");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_rm_r(mem(R::rdi, ARR_LEN), R::rcx);
    m.e.mov_r(R::rsi, mem(R::rdi, ARR_ELEMS));
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::rcx);
    m.e.mov_r(R::rax, mem(R::rsi, 0));
    m.e.mov_r(R::rdx, mem(R::rsi, 8));
    m.e.ret();
}

/// D385：原生字典的哈希索引——四例程。
/// 缘起：原生后端的字典查找是「逐条 rt_streq 线性扫描」，建 n 键字典是 O(n²)；VM／树
/// 的字典是哈希索引（手册：「插入序＋O(1) 查改」），原生后端没兑现。cgen 自身的标签映、
/// 静缓存等大字典首当其冲：8192 节加法链（语言护栏 D112 允许的上界）经自举链编译要
/// 218 秒，cgen 自编译数百秒——时间与二元运算条数的平方成正比。
/// 设计：条目数组原样（插入序——遍历／repr／打印不变），另挂一张 u64 索引表：
/// 槽值＝(hash>>32)<<32 ｜ 条目序号＋1，0＝空；开放寻址线性探测，装载 ≤1/2，无删除
/// （探测必有终）；高 32 位相等才做一次 rt_streq 复核。表随需翻倍（旧表随 bump 不回收，
/// 与旧条目块同律）。取 Go map「哈希值预存省比较」与开放寻址无删除即最简之意；不取
/// 链表桶（多一次间接寻址）与渐进扩容（本语言字典规模小、无并发）。
/// 布局：DictObj＝{tag, len@8, cap@16, entries@24, tab@32, mask@40}（48 B；tab=0＝空字典）。
const DICT_TAB: i32 = 32;
const DICT_MASK: i32 = 40;

/// rt_str_hash(rdi=StrObj*) → rax＝FNV-1a 64（按 UTF-8 字节；叶子：只碰 caller-saved）
fn emit_str_hash(m: &mut Em) {
    m.label("rt_str_hash");
    m.e.mov_r(R::rdx, mem(R::rdi, 8));
    m.e.mov_r_imm64(R::rax, 0xcbf2_9ce4_8422_2325);
    m.e.mov_r_imm64(R::r8, 0x0000_0100_0000_01b3);
    m.e.mov_r(R::rsi, R::rdi);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 16); // 字节起点（StrObj 内联）
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "dh_dn");
    m.label("dh_lp");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx)); // 8A 形不清高位——先归零
    m.e.mov_r8_rm8(R::rcx, mem(R::rsi, 0));
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rax), R::rcx);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Ne, "dh_lp");
    m.label("dh_dn");
    m.e.ret();
}

/// rt_dict_find(rdi=DictObj*, rsi=key StrObj*) → rax＝命中条目序号＋1／0＝缺键
fn emit_dict_find(m: &mut Em) {
    m.label("rt_dict_find");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 24);
    m.e.mov_r(R::r12, R::rdi); // obj
    m.e.mov_r(R::r13, R::rsi); // key
    m.e.mov_r(R::rbx, mem(R::r12, DICT_TAB));
    m.e.test_rm_r(OpRm::Reg(R::rbx), R::rbx);
    m.jcc(Cc::Eq, "dff_miss"); // 无索引表＝空字典
    m.e.mov_r(R::rdi, R::r13);
    m.call("rt_str_hash");
    m.e.mov_r(R::r14, R::rax); // hash
    m.e.mov_r(R::r15, mem(R::r12, DICT_MASK));
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::r15);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 槽位
    m.label("dff_lp");
    m.e.mov_r(R::rdx, mem(R::rbp, -48));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rbx);
    m.e.mov_r(R::rdx, mem(R::rdx, 0)); // 槽值
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "dff_miss");
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 32);
    m.e.mov_r(R::rcx, R::r14);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 32);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::rcx);
    m.jcc(Cc::Ne, "dff_next");
    m.e.mov_r(R::rdx, mem(R::rbp, -48));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rbx);
    m.e.mov_r32_rm32(R::rdx, mem(R::rdx, 0)); // 低 32 位＝序号＋1（零扩展）
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdx); // 条目序号
    m.e.mov_r(R::rcx, mem(R::r12, DICT_ENTRIES));
    m.e.mov_r_imm32(R::r10, ENT_SIZE);
    m.e.imul_r_rm(R::rdx, OpRm::Reg(R::r10));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rcx);
    m.e.mov_r(R::rdi, mem(R::rdx, ENT_KEY));
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_streq"); // 高 32 位相等只是候选——逐字复核
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "dff_next");
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.jmp("dff_ret");
    m.label("dff_next");
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::r15);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.jmp("dff_lp");
    m.label("dff_miss");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.label("dff_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 24);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.mov_r(R::rsp, OpRm::Reg(R::rbp));
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_dict_put(rdi=DictObj*, rsi=key StrObj*, rdx=条目序号)：放入索引表（表已在且容量足）
fn emit_dict_put(m: &mut Em) {
    m.label("rt_dict_put");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // obj
    m.e.mov_r(R::r13, R::rsi); // key
    m.e.mov_r(R::r14, R::rdx); // idx
    m.e.mov_r(R::rcx, mem(R::r12, DICT_TAB));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rcx); // 表基址（跨调用持活值落栈槽）
    m.e.mov_r(R::rdi, R::r13);
    m.call("rt_str_hash");
    m.e.mov_r(R::r15, R::rax); // hash
    m.e.mov_r(R::rcx, mem(R::r12, DICT_MASK));
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r(R::r13, R::rax); // 槽位
    m.label("dpt_lp");
    m.e.mov_r(R::rdx, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.e.alu_r_rm(AluOp::Add, R::rdx, mem(R::rbp, -40));
    m.e.mov_r(R::rcx, mem(R::rdx, 0));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "dpt_put");
    m.e.mov_r(R::rax, R::r13);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_r_rm(AluOp::And, R::rax, mem(R::r12, DICT_MASK));
    m.e.mov_r(R::r13, R::rax);
    m.jmp("dpt_lp");
    m.label("dpt_put");
    m.e.mov_r(R::rax, R::r15);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 32); // 只留高 32 位
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r14);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_r(R::rdx, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.e.alu_r_rm(AluOp::Add, R::rdx, mem(R::rbp, -40));
    m.e.mov_rm_r(mem(R::rdx, 0), R::rax);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.mov_r(R::rsp, OpRm::Reg(R::rbp));
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_dict_ins(rdi=DictObj*, rsi=key StrObj*, rdx=条目序号)：保证索引表在且装载 ≤1/2
/// （首建 8 槽；满则翻倍并重插既有条目），再 rt_dict_put
fn emit_dict_ins(m: &mut Em) {
    m.label("rt_dict_ins");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 24);
    m.e.mov_r(R::r12, R::rdi); // obj
    m.e.mov_r(R::r13, R::rsi); // key
    m.e.mov_r(R::r14, R::rdx); // idx
    m.e.mov_r(R::rbx, mem(R::r12, DICT_TAB));
    m.e.test_rm_r(OpRm::Reg(R::rbx), R::rbx);
    m.jcc(Cc::Ne, "din_have");
    // 首建：8 槽（64 B），清零
    m.e.mov_r_imm32(R::rdi, 64);
    bump_block(m, "dt");
    m.e.mov_r(R::rbx, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    for k in 0..8 {
        m.e.mov_rm_r(mem(R::rbx, 8 * k), R::rcx);
    }
    m.e.mov_r_imm32(R::rcx, 7);
    m.e.mov_rm_r(mem(R::r12, DICT_MASK), R::rcx);
    m.jmp("din_install");
    m.label("din_have");
    // 扩容判：2·len＋1 > mask ⇔ 自增后装载过半
    m.e.mov_r(R::rax, mem(R::r12, DICT_LEN));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::r12, DICT_MASK));
    m.jcc(Cc::Be, "din_put");
    // 新表＝旧表×2：字节＝(mask＋1)·16
    m.e.mov_r(R::rdi, mem(R::r12, DICT_MASK));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "du");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::r12, DICT_MASK)); // 槽数＝(旧 mask＋1)·2
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 1);
    m.e.mov_r(R::rdx, R::rbx);
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10));
    m.label("din_zl");
    m.e.mov_rm_r(mem(R::rdx, 0), R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jcc(Cc::Ne, "din_zl");
    m.e.mov_r(R::rcx, mem(R::r12, DICT_MASK)); // mask←mask·2＋1
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.mov_rm_r(mem(R::r12, DICT_MASK), R::rcx);
    m.label("din_install");
    m.e.mov_rm_r(mem(R::r12, DICT_TAB), R::rbx);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rcx); // j = 0
    m.label("din_rl");
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::r12, DICT_LEN));
    m.jcc(Cc::Ae, "din_put");
    m.e.mov_r(R::rcx, R::rax);
    m.e.mov_r_imm32(R::r10, ENT_SIZE);
    m.e.imul_r_rm(R::rcx, OpRm::Reg(R::r10));
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::r12, DICT_ENTRIES));
    m.e.mov_r(R::rsi, mem(R::rcx, ENT_KEY));
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -48));
    m.call("rt_dict_put");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -48), 1);
    m.jmp("din_rl");
    m.label("din_put");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r(R::rdx, R::r14);
    m.call("rt_dict_put");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 24);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.mov_r(R::rsp, OpRm::Reg(R::rbp));
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_dict_set(rdi=DictObj*, rsi=key StrObj*, rdx=Val* src)：
/// 已有键原位换值保插入序（Q053 香蕉 5→6 仍居第二位）；缺键追加（满则 cap×2 换块）
/// 并入哈希索引（D385——查找改走 rt_dict_find，见上）
fn emit_dict_set(m: &mut Em) {
    m.label("rt_dict_set");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // obj
    m.e.mov_r(R::r13, R::rsi); // key
    m.e.mov_r(R::r14, R::rdx); // src
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_dict_find"); // rax＝命中序号＋1／0＝缺键
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "ds_miss");
    // 命中：原位换值
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_r_imm32(R::r10, ENT_SIZE);
    m.e.imul_r_rm(R::rcx, OpRm::Reg(R::r10));
    m.e.alu_r_rm(AluOp::Add, R::rcx, mem(R::r12, DICT_ENTRIES));
    copy_val(m, R::rcx, ENT_TAG, R::r14, 0);
    m.jmp("ds_ret");
    m.label("ds_miss");
    m.e.mov_r(R::rbx, mem(R::r12, DICT_ENTRIES));
    m.e.mov_r(R::rax, mem(R::r12, DICT_LEN));
    m.e.mov_r(R::r10, mem(R::r12, DICT_CAP));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
    m.jcc(Cc::B, "ds_app");
    // 新 cap 用 r15 持有（r10 会被 bump_block 内部占用为 HeapEnd——M4-19：
    // 曾致 CAP 存成堆界→永不再增长→第 5+ 条溢出条目块写穿邻接堆对象）
    m.e.mov_r(R::r15, mem(R::r12, DICT_CAP));
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Ne, "ds_g1");
    m.e.mov_r_imm32(R::r15, 4);
    m.jmp("ds_g2");
    m.label("ds_g1");
    m.e.shl_rm_imm8(OpRm::Reg(R::r15), 1);
    m.label("ds_g2");
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r_imm32(R::r11, ENT_SIZE);
    m.e.imul_r_rm(R::rdi, OpRm::Reg(R::r11));
    bump_block(m, "ds");
    m.e.mov_r(R::rcx, R::rax); // 新块
    m.e.mov_r(R::rsi, mem(R::r12, DICT_ENTRIES)); // 旧块
    m.e.mov_r(R::rdx, mem(R::r12, DICT_LEN));
    m.e.mov_r_imm32(R::r11, ENT_SIZE);
    m.e.imul_r_rm(R::rdx, OpRm::Reg(R::r11));
    m.e.mov_rm_r(mem(R::r12, DICT_ENTRIES), R::rcx);
    m.e.mov_rm_r(mem(R::r12, DICT_CAP), R::r15);
    m.e.mov_r(R::rdi, R::rcx);
    m.call("rt_memcpy");
    m.e.mov_r(R::rbx, R::rcx); // entries 换新
    m.label("ds_app");
    m.e.mov_r(R::r10, mem(R::r12, DICT_LEN));
    m.e.mov_r_imm32(R::rax, ENT_SIZE);
    m.e.imul_r_rm(R::r10, OpRm::Reg(R::rax));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rbx); // 新 entry 基址
    m.e.mov_rm_r(mem(R::r10, ENT_KEY), R::r13);
    copy_val(m, R::r10, ENT_TAG, R::r14, 0);
    // 入索引（在 len 自增之前——扩容判按「自增后的条数」）
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r(R::rdx, mem(R::r12, DICT_LEN));
    m.call("rt_dict_ins");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::r12, DICT_LEN), 1);
    m.label("ds_ret");
    m.e.mov_r(R::rax, R::r12);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_dict_new(rdi=对数, rsi=src Vals*（键值连续：键 Val+值 Val 交替 32B/对）) → rax=DictObj*
/// （键必须 TAG_STR——VM BuildDict 文案逐字；重复键后者覆写前者，与 DictInner::set 同构）
fn emit_dict_new(m: &mut Em) {
    m.label("rt_dict_new");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // 对数
    m.e.mov_r(R::r13, R::rsi); // src
    m.e.mov_r_imm32(R::rdi, 48);
    bump_block(m, "dn");
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx); // rc
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem(R::rax, DICT_LEN), R::rcx);
    m.e.mov_rm_r(mem(R::rax, DICT_CAP), R::rcx);
    m.e.mov_rm_r(mem(R::rax, DICT_ENTRIES), R::rcx);
    m.e.mov_rm_r(mem(R::rax, DICT_TAB), R::rcx); // 无索引表（首建时再挂——D385）
    m.e.mov_rm_r(mem(R::rax, DICT_MASK), R::rcx);
    m.e.mov_r(R::r14, R::rax); // obj
    m.e.mov_rm_r(mem(R::rbp, -32), R::rcx); // i = 0
    m.label("dn_lp");
    m.e.mov_r(R::rcx, mem(R::rbp, -32));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r12);
    m.jcc(Cc::Ae, "dn_dn");
    m.e.mov_r(R::rax, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 5);
    m.e.mov_r(R::r9, R::r13);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r9), R::rax); // 键 Val* 基址（寄存器降址：−32*i）
    m.e.mov_r(R::rax, R::r9);
    m.e.mov_r(R::rdx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), TAG_STR as i8);
    m.jcc(Cc::Eq, "dn_key");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_DKEY_GET));
    m.e.mov_r_imm32(R::rsi, MSG_DKEY_GET.len() as i32);
    emit_code(m, errcode::classify(MSG_DKEY_GET)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("dn_key");
    m.e.mov_r(R::rsi, mem(R::rax, 8)); // key StrObj*
    m.e.mov_r(R::rdx, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // 值 Val*（键槽下方 16B）
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_dict_set");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -32), 1);
    m.jmp("dn_lp");
    m.label("dn_dn");
    m.e.mov_r(R::rax, R::r14);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_index_get(rdi=dst Val*, rsi=target Val*, rdx=idx Val*)（vm.rs index_get 逐字对齐）
fn emit_index_get(m: &mut Em) {
    m.label("rt_index_get");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // dst
    m.e.mov_r(R::r13, R::rsi); // target
    m.e.mov_r(R::r14, R::rdx); // idx
    m.e.mov_r(R::rax, mem(R::r13, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "ig_arr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "ig_dict");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_IXGET_ONLY));
    m.e.mov_r_imm32(R::rsi, MSG_IXGET_ONLY.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_IXGET_ONLY)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    // —— 数组[int]：负尾索引 = len+i；越界动态拼装（文案用原始 i）——
    // 严查收窄（2026-10-28）：BIG 能收 i64 即受（值等价放行——文转数 BIG 恒形与
    // 整除未归一表征曾使同一值在此 die 而树/VM 受）；收不得 → D326 原值诊断
    // （rt_die_ix_big；不再卷 i64::MAX）。
    m.label("ig_arr");
    m.e.mov_r(R::r15, mem(R::r13, 8)); // ArrObj*
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "ig_int");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "ig_big");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_IXGET_INT));
    m.e.mov_r_imm32(R::rsi, MSG_IXGET_INT.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_IXGET_INT)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("ig_big");
    m.e.mov_r(R::rdi, mem(R::r14, 8)); // BigObj*
    m.e.mov_rm_r(mem(R::rbp, -48), R::rdi); // D326：保留原对象，收不得时原值入文案
    m.call("rt_big_to_i64"); // r11=值 rdx=可收窄
    m.e.mov_rm_r(mem(R::r14, 8), R::r11); // 槽位回写（tag 留 BIG——ig_int 只读 payload）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "ig_int");
    m.e.mov_r(R::rdi, mem(R::rbp, -48)); // BigObj* 原值
    m.e.mov_r(R::rsi, mem(R::r15, ARR_LEN));
    m.call("rt_die_ix_big"); // 不返回
    m.label("ig_int");
    m.e.mov_r(R::rcx, mem(R::r14, 8)); // i
    m.e.mov_r(R::rdx, mem(R::r15, ARR_LEN)); // len
    m.e.mov_r(R::rax, R::rcx);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ge, "ig_pos");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rdx); // ii = len+i
    m.label("ig_pos");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "ig_oob");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Ge, "ig_oob");
    m.e.mov_r(R::rsi, mem(R::r15, ARR_ELEMS));
    m.e.mov_r(R::r10, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r10);
    copy_val(m, R::r12, 0, R::rsi, 0);
    m.jmp("ig_ret");
    m.label("ig_oob");
    m.e.mov_r(R::rdi, R::rcx); // 原始 i
    m.e.mov_r(R::rsi, R::rdx); // len
    m.call("rt_die_ix");
    // —— 字典[文字]：线性扫描；缺键动态拼装 ——
    m.label("ig_dict");
    m.e.mov_r(R::r15, mem(R::r13, 8)); // DictObj*
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "ig_key");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_DKEY_GET));
    m.e.mov_r_imm32(R::rsi, MSG_DKEY_GET.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_DKEY_GET)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("ig_key");
    // D385：哈希索引查找（曾逐条 rt_streq 线性扫描）
    m.e.mov_r(R::rdi, mem(R::r13, 8)); // DictObj*
    m.e.mov_r(R::rsi, mem(R::r14, 8));
    m.call("rt_dict_find");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "ig_miss");
    m.e.mov_r(R::rcx, mem(R::r15, DICT_ENTRIES));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.mov_r_imm32(R::r10, ENT_SIZE);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r10));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax); // 源基址须持在 rcx——copy_val 以 rax 中转
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), ENT_TAG as i8);
    copy_val(m, R::r12, 0, R::rcx, 0);
    m.jmp("ig_ret");
    m.label("ig_miss");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.call("rt_die_dkey");
    m.label("ig_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_index_set(rdi=target, rsi=idx, rdx=src Val*)（vm.rs index_set 逐字——set 族文案无类型名）
fn emit_index_set(m: &mut Em) {
    m.label("rt_index_set");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // target
    m.e.mov_r(R::r13, R::rsi); // idx
    m.e.mov_r(R::r14, R::rdx); // src
    m.e.mov_r(R::rax, mem(R::r12, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "is_arr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "is_dict");
    die_static(m, MSG_IXSET_ONLY);
    m.label("is_arr");
    m.e.mov_r(R::r15, mem(R::r12, 8));
    m.e.mov_r(R::rax, mem(R::r13, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "is_int");
    // 严查收窄（2026-10-28）：BIG 能收 i64 即受；收不得 → D326 原值诊断
    // （不再伪造 i64::MAX）。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "is_big");
    die_static(m, MSG_IXSET_INT);
    m.label("is_big");
    m.e.mov_r(R::rdi, mem(R::r13, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rdi); // D326：保留原对象
    m.call("rt_big_to_i64");
    m.e.mov_rm_r(mem(R::r13, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "is_int");
    m.e.mov_r(R::rdi, mem(R::rbp, -40)); // BigObj* 原值
    m.e.mov_r(R::rsi, mem(R::r15, ARR_LEN));
    m.call("rt_die_ix_big"); // 不返回
    m.label("is_int");
    m.e.mov_r(R::rcx, mem(R::r13, 8)); // i
    m.e.mov_r(R::rdx, mem(R::r15, ARR_LEN));
    m.e.mov_r(R::rax, R::rcx);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ge, "is_pos");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rdx);
    m.label("is_pos");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "is_oob");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Ge, "is_oob");
    m.e.mov_r(R::rsi, mem(R::r15, ARR_ELEMS));
    m.e.mov_r(R::r10, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r10);
    copy_val(m, R::rsi, 0, R::r14, 0);
    m.jmp("is_ret");
    m.label("is_oob");
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rsi, R::rdx);
    m.call("rt_die_ix");
    m.label("is_dict");
    m.e.mov_r(R::r15, mem(R::r12, 8));
    m.e.mov_r(R::rax, mem(R::r13, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "is_key");
    die_static(m, MSG_IXSET_KEY);
    m.label("is_key");
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, mem(R::r13, 8));
    m.e.mov_r(R::rdx, R::r14);
    m.call("rt_dict_set");
    m.label("is_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_iter_new(rdi=src Val*) → rax=IterObj*（快照复制——VM IterNew 同构：
/// 数组元素浅拷/字符串逐码点造单字 StrObj/字典键快照；循环内变更不影响本轮序列）
fn emit_iter_new(m: &mut Em) {
    m.label("rt_iter_new");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    m.e.mov_r(R::r12, R::rdi); // src Val*
    m.e.mov_r(R::rax, mem(R::r12, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "it_str");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "it_arr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "it_dict");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BOOL as i8);
    m.jcc(Cc::Eq, "it_dbool");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Eq, "it_dnull");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "it_dnum");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FLT as i8);
    m.jcc(Cc::Eq, "it_dnum");
    die_static(m, MSG_ITER_FN);
    m.label("it_dbool");
    die_static(m, MSG_ITER_BOOL);
    m.label("it_dnull");
    die_static(m, MSG_ITER_NULL);
    m.label("it_dnum");
    die_static(m, MSG_ITER_NUM);
    // —— 数组：元素浅拷 ——
    m.label("it_arr");
    m.e.mov_r(R::r13, mem(R::r12, 8)); // ArrObj*
    m.e.mov_r(R::r14, mem(R::r13, ARR_LEN)); // n
    m.e.mov_r(R::rdi, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "ia");
    m.e.mov_r(R::r15, R::rax);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // 块基落槽（头组装用）
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, mem(R::r13, ARR_ELEMS));
    m.e.mov_r(R::rdx, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 4);
    m.call("rt_memcpy");
    m.jmp("it_hdr");
    // —— 字典：键快照（StrObj 永生——指针快照与 VM 的 Rc 新串同构）——
    m.label("it_dict");
    m.e.mov_r(R::r13, mem(R::r12, 8)); // DictObj*
    m.e.mov_r(R::r14, mem(R::r13, DICT_LEN)); // n（it_hdr 组装 ITER_LEN 用——倒计数不得占 r14，M4-10）
    m.e.mov_r(R::rdi, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "id");
    m.e.mov_r(R::r15, R::rax); // 快照写游标
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // 块基落槽
    m.e.mov_r(R::rcx, mem(R::r13, DICT_ENTRIES)); // entries 游标（bump 后装载——bump 内部占 rcx，M4-10b）
    m.e.mov_r(R::r12, R::r14); // src 已退役——r12 作倒计数
    m.label("id_lp");
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Eq, "it_hdr");
    m.e.mov_r_imm32(R::r10, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r15, 0), R::r10);
    m.e.mov_r(R::r10, mem(R::rcx, ENT_KEY));
    m.e.mov_rm_r(mem(R::r15, 8), R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 16);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), ENT_SIZE as i8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r12), 1);
    m.jmp("id_lp");
    // —— 字符串：逐码点造单字 StrObj ——
    m.label("it_str");
    m.e.mov_r(R::r13, mem(R::r12, 8)); // StrObj*
    m.e.mov_r(R::rdi, R::r13);
    m.call("rt_cp_count");
    m.e.mov_r(R::r14, R::rax); // n
    m.e.mov_r(R::rdi, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "is");
    m.e.mov_r(R::r15, R::rax); // 快照写游标
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // 块基落槽
    m.e.lea_r_m(R::r12, Mem::disp(R::r13, 16)); // bytes 游标（lea——mov 会装载串字节本身，M4-8）
    m.e.mov_r(R::r13, mem(R::r13, 8)); // 剩余字节
    m.label("is_lp");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "is_done");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_cp_step"); // → rax=新指针, rdx=新剩余, rcx=码点字节长
    m.e.mov_r(R::r12, R::rax);
    m.e.mov_r(R::r13, R::rdx);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rcx); // 码点长落槽（跨 rt_str_new）
    m.e.mov_r(R::rdi, R::rcx);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax); // bytes——rt_memcpy 不碰 r9
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.mov_r(R::rdx, R::r10);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, R::r12);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r10); // src = 步进后指针 − 码点长
    m.call("rt_memcpy"); // 码点字节入新串（漏拷则快照全零——M4-9）
    m.e.mov_r_imm32(R::r10, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r15, 0), R::r10);
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 16);
    m.e.mov_rm_r(mem(R::r15, 8), R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 16);
    m.jmp("is_lp");
    m.label("is_done");
    // —— 头（r14=len, elems 块基在 [rbp-64]——str/dict 臂游标已步进，基址从槽取）——
    m.label("it_hdr");
    m.e.mov_r_imm32(R::rdi, 32);
    bump_block(m, "ih");
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx); // rc
    m.e.mov_rm_r(mem(R::rax, ITER_LEN), R::r14);
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem(R::rax, ITER_POS), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.mov_rm_r(mem(R::rax, ITER_ELEMS), R::rcx);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_iter_next(rdi=IterObj*, rsi=cur Val*, rdx=ok Val*)：
/// pos<len → cur=elems[pos++]、ok=true；否则 ok=false（cur 保持——VM 同形）
fn emit_iter_next(m: &mut Em) {
    m.label("rt_iter_next");
    m.e.mov_r(R::rcx, mem(R::rdi, ITER_POS));
    m.e.mov_r(R::r8, mem(R::rdi, ITER_LEN));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r8);
    m.jcc(Cc::Ae, "in_end");
    m.e.mov_r(R::r9, mem(R::rdi, ITER_ELEMS));
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::rcx);
    copy_val(m, R::rsi, 0, R::r9, 0);
    m.e.mov_r(R::r10, mem(R::rdi, ITER_POS));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(mem(R::rdi, ITER_POS), R::r10);
    m.e.mov_r_imm32(R::r10, TAG_BOOL as i32);
    m.e.mov_rm_r(mem(R::rdx, 0), R::r10);
    m.e.mov_r_imm32(R::r10, 1);
    m.e.mov_rm_r(mem(R::rdx, 8), R::r10);
    m.e.ret();
    m.label("in_end");
    m.e.mov_r_imm32(R::r10, TAG_BOOL as i32);
    m.e.mov_rm_r(mem(R::rdx, 0), R::r10);
    m.e.mov_r_imm32(R::r10, 0);
    m.e.mov_rm_r(mem(R::rdx, 8), R::r10);
    m.e.ret();
}

/// 类型 臂共用尾：静态名 → rt_str_new → 拷字节 → (TAG_STR, StrObj*)
fn ty_tail(m: &mut Em, s: &'static str, lbl: &str) {
    m.label(lbl);
    m.e.mov_r_imm32(R::rdi, s.len() as i32);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax); // bytes——rt_memcpy 不碰 r9
    m.mov_r_sym(R::rsi, DataSym::Static(s));
    m.e.mov_r_imm32(R::rdx, s.len() as i32);
    m.e.mov_r(R::rdi, R::r9);
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // StrObj*
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
}

/// rt_builtin(rdi=id, rsi=argc, rdx=args 基址 Val*) → rax=tag, rdx=pay
/// M4a 四内置（契约第 3/5/7/8 条）：长度=1 追加=2 弹出=3 段=4；参数/类型诊断与 builtins.rs 逐字
/// 实参槽随寄存器编号降址：args[i] 在基址 −16i（与被调方序言同一契约——M4-7）
fn emit_builtin(m: &mut Em) {
    m.label("rt_builtin");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 128); // D213：96→128（errpipe 三槽）
    m.e.mov_r(R::r12, R::rdi); // id
    m.e.mov_r(R::r13, R::rsi); // argc
    m.e.mov_r(R::r14, R::rdx); // args 基址
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_LEN as i8);
    m.jcc(Cc::Eq, "bu_len");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_PUSH as i8);
    m.jcc(Cc::Eq, "bu_push");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_POP as i8);
    m.jcc(Cc::Eq, "bu_pop");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_SEG as i8);
    m.jcc(Cc::Eq, "bu_seg");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_HAS as i8);
    m.jcc(Cc::Eq, "bu_has");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ISEMPTY as i8);
    m.jcc(Cc::Eq, "bu_ie");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_TOSTR as i8);
    m.jcc(Cc::Eq, "bu_ts");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_QUOTE as i8);
    m.jcc(Cc::Eq, "bu_qt");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_TYPEOF as i8);
    m.jcc(Cc::Eq, "bu_ty");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_VAL as i8);
    m.jcc(Cc::Eq, "bu_va");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_LINES as i8);
    m.jcc(Cc::Eq, "bu_ln");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_LIST as i8);
    m.jcc(Cc::Eq, "bu_li");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_CLOCK as i8);
    m.jcc(Cc::Eq, "bu_ck");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_WRITEF as i8);
    m.jcc(Cc::Eq, "bu_wf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_READF as i8);
    m.jcc(Cc::Eq, "bu_rf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ARGS as i8);
    m.jcc(Cc::Eq, "bu_ar");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_READL as i8);
    m.jcc(Cc::Eq, "bu_rl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_SEED as i8);
    m.jcc(Cc::Eq, "bu_sd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_RANDOM as i8);
    m.jcc(Cc::Eq, "bu_rd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_FIND as i8);
    m.jcc(Cc::Eq, "bu_fd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_SPLIT as i8);
    m.jcc(Cc::Eq, "bu_sp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_JOIN as i8);
    m.jcc(Cc::Eq, "bu_jn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_REPLACE as i8);
    m.jcc(Cc::Eq, "bu_rp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_TRIM as i8);
    m.jcc(Cc::Eq, "bu_tm");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_UPPER as i8);
    m.jcc(Cc::Eq, "bu_up");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_LOWER as i8);
    m.jcc(Cc::Eq, "bu_lo");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_STARTSW as i8);
    m.jcc(Cc::Eq, "bu_sw");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ENDSW as i8);
    m.jcc(Cc::Eq, "bu_ew");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_TONUM as i8);
    m.jcc(Cc::Eq, "bu_tn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_AND as i8);
    m.jcc(Cc::Eq, "bu_bd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_IOR as i8);
    m.jcc(Cc::Eq, "bu_io");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_XOR as i8);
    m.jcc(Cc::Eq, "bu_xo");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_NOT as i8);
    m.jcc(Cc::Eq, "bu_nt");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_SHL as i8);
    m.jcc(Cc::Eq, "bu_sl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_SHR as i8);
    m.jcc(Cc::Eq, "bu_sr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_WRITEB as i8);
    m.jcc(Cc::Eq, "bu_wb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_READB as i8);
    m.jcc(Cc::Eq, "bu_rb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_CHAR as i8);
    m.jcc(Cc::Eq, "bu_ch");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_STDIN as i8);
    m.jcc(Cc::Eq, "bu_si");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_WARN as i8);
    m.jcc(Cc::Eq, "bu_wn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ORD as i8);
    m.jcc(Cc::Eq, "bu_od");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_SORT as i8);
    m.jcc(Cc::Eq, "bu_st");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_KEEP as i8);
    m.jcc(Cc::Eq, "bu_ke");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ROUND as i8);
    m.jcc(Cc::Eq, "bu_rn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ASSERT as i8);
    m.jcc(Cc::Eq, "bu_as");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ASSERT_EQ as i8);
    m.jcc(Cc::Eq, "bu_ae");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_WSE as i8);
    m.jcc(Cc::Eq, "bu_ws");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_UNLINK as i8);
    m.jcc(Cc::Eq, "bu_un");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_MKDIR as i8);
    m.jcc(Cc::Eq, "bu_mkd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_RMDIR as i8);
    m.jcc(Cc::Eq, "bu_rmd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_RENAME as i8);
    m.jcc(Cc::Eq, "bu_ren");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_READDIR as i8);
    m.jcc(Cc::Eq, "bu_ld");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_EXISTS as i8);
    m.jcc(Cc::Eq, "bu_ex");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ISDIR as i8);
    m.jcc(Cc::Eq, "bu_idir");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ISFILE as i8);
    m.jcc(Cc::Eq, "bu_ifil");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_GETCWD as i8);
    m.jcc(Cc::Eq, "bu_gcwd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_GETENV as i8);
    m.jcc(Cc::Eq, "bu_env");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ENVLIST as i8);
    m.jcc(Cc::Eq, "bu_envl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_ISLINK as i8);
    m.jcc(Cc::Eq, "bu_islnk");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_READLINK as i8);
    m.jcc(Cc::Eq, "bu_rlnk");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_FILESIZE as i8);
    m.jcc(Cc::Eq, "bu_fsz");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_MTIME as i8);
    m.jcc(Cc::Eq, "bu_mt");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_CHDIR as i8);
    m.jcc(Cc::Eq, "bu_cd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_READABLE as i8);
    m.jcc(Cc::Eq, "bu_rdbl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_WRITABLE as i8);
    m.jcc(Cc::Eq, "bu_wrbl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_EXECUTABLE as i8);
    m.jcc(Cc::Eq, "bu_xecl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_RUN as i8);
    m.jcc(Cc::Eq, "bu_run");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_EXEC as i8);
    m.jcc(Cc::Eq, "bu_exit");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_SETENV as i8);
    m.jcc(Cc::Eq, "bu_se");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), BUILTIN_UNSETENV as i8);
    m.jcc(Cc::Eq, "bu_ue");
    die_static(m, MSG_BUILTIN_M4B);
    // —— 长度：str=码点数（「中英双语」=4）/ arr=dict=len ——
    m.label("bu_len");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_len1");
    die_static(m, MSG_LEN_ARGC);
    m.label("bu_len1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_lenstr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_lencont");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "bu_lencont");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_LEN_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_LEN_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_LEN_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_lenstr");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.call("rt_cp_count");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_lencont");
    m.e.mov_r(R::rcx, mem(R::r14, 8));
    m.e.mov_r(R::rdx, mem(R::rcx, ARR_LEN)); // Arr/Dict 的 len 同偏移
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    // —— 追加：别名语义（头内 len/元素块——D043）——
    m.label("bu_push");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_push2");
    die_static(m, MSG_PUSH_ARGC);
    m.label("bu_push2");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_push3");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_PUSH_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_PUSH_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_PUSH_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_push3");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r14, -16)); // args[1]
    m.call("rt_arr_push");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");
    // —— 弹出：空数组 = 诊断不静默 ——
    m.label("bu_pop");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_pop1");
    die_static(m, MSG_POP_ARGC);
    m.label("bu_pop1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_pop2");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_POP_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_POP_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_POP_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_pop2");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.call("rt_arr_pop"); // → rax=tag, rdx=pay
    m.jmp("bu_done");
    // —— 段：码点含两端切片；越界动态拼装 ——
    m.label("bu_seg");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::Eq, "bu_seg3");
    die_static(m, MSG_SEG_ARGC);
    m.label("bu_seg3");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_sseg");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_SEG_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_SEG_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_SEG_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_sseg");
    // 严查收窄（2026-10-28）：起止 BIG 能收 i64 即受；收不得 → 「段的起止过大」
    // （VM builtins 段 的 Int 臂 to_i64 fail 同文；非数仍 die 需要整数）
    m.e.mov_r(R::rax, mem(R::r14, -16)); // args[1].tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_sega");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_sgb1");
    die_static(m, MSG_SEG_IDX);
    m.label("bu_sgb1");
    m.e.mov_r(R::rdi, mem(R::r14, -8));
    m.call("rt_big_to_i64");
    m.e.mov_rm_r(mem(R::r14, -8), R::r11);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "bu_sega");
    die_static(m, MSG_SEG_BIG);
    m.label("bu_sega");
    m.e.mov_r(R::rax, mem(R::r14, -32)); // args[2].tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_segb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_sgb2");
    die_static(m, MSG_SEG_IDX);
    m.label("bu_sgb2");
    m.e.mov_r(R::rdi, mem(R::r14, -24));
    m.call("rt_big_to_i64");
    m.e.mov_rm_r(mem(R::r14, -24), R::r11);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "bu_segb");
    die_static(m, MSG_SEG_BIG);
    m.label("bu_segb");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // StrObj*
    m.e.mov_r(R::r12, mem(R::r14, -8)); // a
    m.e.mov_r(R::r13, mem(R::r14, -24)); // b
    m.e.mov_r(R::rdi, R::r15);
    m.call("rt_cp_count"); // rax = n
                           // 界检查（builtins.rs 逐字＋D119 空区间律）：a<0 || b<0 || a>n || b>=n || a>b+1
                           // （曾 a<0 || b>=n || a>b——空区间 a==b+1 曾 die；Rust/Go/Java 空区间合法同族）
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::S, "bu_soob");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::S, "bu_soob");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r13), R::rax);
    m.jcc(Cc::Ge, "bu_soob");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r12), R::rax);
    m.jcc(Cc::Gt, "bu_soob");
    m.e.mov_r(R::rcx, R::r12);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r13);
    m.jcc(Cc::Gt, "bu_soob");
    // D119 空区间直通：a == b+1 → 空文字（扫描环不适用——cp==b 先于 cp==a 命中，
    // start 槽永不落笔；rt_str_new(0) 即空 StrObj）
    m.jcc(Cc::Eq, "bu_sempty");
    // 单走定位字节区间 [start, end)：cp==a 记起点、cp==b 经 rt_cp_step 得终点
    m.e.lea_r_m(R::rcx, Mem::disp(R::r15, 16)); // p = 字节区地址（lea——mov 会把串字节当指针，M4-8）
    m.e.mov_rm_r(mem(R::rbp, -80), R::rcx); // p
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.e.mov_rm_r(mem(R::rbp, -88), R::rcx); // 剩余
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem(R::rbp, -96), R::rcx); // cp 下标
    m.label("bu_slp");
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r(R::rsi, mem(R::rbp, -88));
    m.e.mov_r(R::rcx, mem(R::rbp, -96));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r12); // cp == a？
    m.jcc(Cc::Ne, "bu_snoa");
    m.e.mov_rm_r(mem(R::rbp, -112), R::rdi); // start = p（步进前）
    m.label("bu_snoa");
    m.e.mov_r(R::rcx, mem(R::rbp, -96));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r13); // cp == b？
    m.jcc(Cc::Ne, "bu_sstep");
    m.call("rt_cp_step"); // rax = p + 本码点字节长 = 区间尾
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax); // end
    m.jmp("bu_scut");
    m.label("bu_sstep");
    m.call("rt_cp_step");
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -88), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -96), 1);
    m.jmp("bu_slp");
    // D119 空区间支（死区——仅由守卫 je 抵达；曾插在扫描设置与扫描环之间，
    // 非空调用顺流掉进空支＝全段返空——d119_seg_empty_native 当场擒获）
    m.label("bu_sempty");
    m.e.mov_r_imm32(R::rdi, 0);
    m.call("rt_str_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // StrObj*
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_soob");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r(R::rdx, R::rax); // n
    m.call("rt_die_seg");
    m.label("bu_scut");
    // byte_len = end − start → rt_str_new → memcpy → (TAG_STR, StrObj*)
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::r10, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax); // byte_len 落槽（str_new 穿 rax）
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax); // bytes——rt_memcpy 不碰 r9
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, mem(R::rbp, -112));
    m.e.mov_r(R::rdx, mem(R::rbp, -120));
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // StrObj*
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    // —— 含（M4b）：数组逐元素 ops::eq（rt_val_eq——同类容器走 rt_deep_eq 迭代机 D397，
    //    空参与即死 D037）；字典查键 ——
    // 槽：[rbp-48]=i [rbp-56]=entries
    m.label("bu_has");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_has2");
    die_static(m, MSG_HAS_ARGC);
    m.label("bu_has2");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_ha");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "bu_hd");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_HAS_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_HAS_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_HAS_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_ha");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // ArrObj*
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // i = 0
    m.label("bu_ha_lp");
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_r(R::r10, mem(R::r15, ARR_LEN));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r10);
    m.jcc(Cc::Ae, "bu_hfalse");
    m.e.mov_r(R::rax, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r10, mem(R::r15, ARR_ELEMS));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_r(R::rdi, R::rax); // 元素 Val*
    m.e.lea_r_m(R::rsi, Mem::disp(R::r14, -16)); // args[1]
    m.call("rt_val_eq"); // D397：ops::eq 入口（同类容器走 rt_deep_eq 迭代机）
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_htrue");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -48), 1);
    m.jmp("bu_ha_lp");
    m.label("bu_hd");
    m.e.mov_r(R::rax, mem(R::r14, -16)); // args[1].tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_hd2");
    die_static(m, MSG_HAS_KEY);
    m.label("bu_hd2");
    // D385：哈希索引查找（曾逐条 rt_streq 线性扫描）
    m.e.mov_r(R::rdi, mem(R::r14, 8)); // DictObj*
    m.e.mov_r(R::rsi, mem(R::r14, -8)); // args[1] payload
    m.call("rt_dict_find");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_hfalse");
    m.label("bu_htrue");
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.e.mov_r_imm32(R::rdx, 1);
    m.jmp("bu_done");
    m.label("bu_hfalse");
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");
    // —— 是空：len==0（文字/数组/字典同臂——字节空 ⇔ 码点空）——
    m.label("bu_ie");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ie1");
    die_static(m, MSG_EMPTY_ARGC);
    m.label("bu_ie1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ies");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_iec");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "bu_iec");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_EMPTY_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_EMPTY_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_EMPTY_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_ies");
    m.e.mov_r(R::rcx, mem(R::r14, 8));
    m.e.mov_r(R::rdx, mem(R::rcx, 8)); // 字节长
    m.jmp("bu_iej");
    m.label("bu_iec");
    m.e.mov_r(R::rcx, mem(R::r14, 8));
    m.e.mov_r(R::rdx, mem(R::rcx, ARR_LEN)); // Arr/Dict 的 len 同偏移
    m.label("bu_iej");
    m.e.mov_r(R::rcx, R::rdx); // len 暂存（rdx 让位布尔载荷）
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "bu_done"); // len≠0 → 假
    m.e.mov_r_imm32(R::rdx, 1); // len==0 → 真
    m.jmp("bu_done");
    // —— 转字：D034 顶打印形（rt_val_to_str 单一事实源；文字透传）——
    m.label("bu_ts");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ts1");
    die_static(m, MSG_TOSTR_ARGC);
    m.label("bu_ts1");
    m.e.mov_r(R::rdi, R::r14); // args[0] Val*
    m.call("rt_val_to_str");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    // —— 引：文字加半角引号（无转义——builtins.rs format! 同形）——
    m.label("bu_qt");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_qt1");
    die_static(m, MSG_QUOTE_ARGC);
    m.label("bu_qt1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_qt2");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_QUOTE_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_QUOTE_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_QUOTE_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_qt2");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // StrObj*
    m.e.mov_r(R::r10, mem(R::r15, 8)); // len
                                       // —— D065 壳律：两遍走。第一遍数需转义字节（" \ \n \t \r 各 1→2 字节）——
    m.e.lea_r_m(R::r11, Mem::disp(R::r15, 16)); // 源游标
    m.e.mov_r(R::r8, R::r11);
    m.e.alu_r_rm(AluOp::Add, R::r8, R::r10); // 源尾
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx)); // 额外字节数
    m.label("bu_qt_c1");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r8);
    m.jcc(Cc::Ae, "bu_qt_c9");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // 8A 不零扩展
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0A);
    m.jcc(Cc::Eq, "bu_qt_cx");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x09);
    m.jcc(Cc::Eq, "bu_qt_cx");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0D);
    m.jcc(Cc::Eq, "bu_qt_cx");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x22);
    m.jcc(Cc::Eq, "bu_qt_cx");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x5C);
    m.jcc(Cc::Ne, "bu_qt_cn");
    m.label("bu_qt_cx");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.label("bu_qt_cn");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("bu_qt_c1");
    m.label("bu_qt_c9");
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_r_rm(AluOp::Add, R::rdi, R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 2); // len+额外+两引号
    m.e.push_r(R::r10); // rt_str_new 踩 r10
    m.call("rt_str_new");
    m.e.pop_r(R::r10);
    m.e.mov_r(R::r9, R::rax); // 目标基址
    m.e.mov_r_imm32(R::rax, b'"' as i32);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rax);
    // —— 第二遍：照表落字节 ——
    m.e.lea_r_m(R::r11, Mem::disp(R::r15, 16));
    m.e.mov_r(R::r8, R::r11);
    m.e.alu_r_rm(AluOp::Add, R::r8, R::r10);
    m.e.lea_r_m(R::rdi, Mem::disp(R::r9, 1)); // 目标游标
    m.label("bu_qt_w1");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r8);
    m.jcc(Cc::Ae, "bu_qt_w9");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // 8A 不零扩展
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0A);
    m.jcc(Cc::Eq, "bu_qt_en");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x09);
    m.jcc(Cc::Eq, "bu_qt_et");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x0D);
    m.jcc(Cc::Eq, "bu_qt_er");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x22);
    m.jcc(Cc::Eq, "bu_qt_es");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x5C);
    m.jcc(Cc::Eq, "bu_qt_es");
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rax); // 普通字节
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("bu_qt_w1");
    m.label("bu_qt_en");
    m.e.mov_r_imm32(R::rdx, b'n' as i32);
    m.jmp("bu_qt_ww");
    m.label("bu_qt_et");
    m.e.mov_r_imm32(R::rdx, b't' as i32);
    m.jmp("bu_qt_ww");
    m.label("bu_qt_er");
    m.e.mov_r_imm32(R::rdx, b'r' as i32);
    m.jmp("bu_qt_ww");
    m.label("bu_qt_es");
    m.e.mov_r(R::rdx, R::rax); // " 与 \ 原样保留
    m.label("bu_qt_ww");
    m.e.mov_r_imm32(R::rax, b'\\' as i32);
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("bu_qt_w1");
    m.label("bu_qt_w9");
    m.e.mov_r_imm32(R::rax, b'"' as i32);
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rax);
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // StrObj*
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    // —— 类型：type_name 全谱（value.rs 单一事实源；内置函数亦「函数」）——
    m.label("bu_ty");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ty1");
    die_static(m, MSG_TYPE_ARGC);
    m.label("bu_ty1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_tys");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BOOL as i8);
    m.jcc(Cc::Eq, "bu_tyb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Eq, "bu_tyn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_tya");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Eq, "bu_tyd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FN as i8);
    m.jcc(Cc::Eq, "bu_tyf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BUILTIN as i8);
    m.jcc(Cc::Eq, "bu_tyf");
    m.jmp("bu_tyn2"); // INT/FLT → 数
    ty_tail(m, S_T_NUM, "bu_tyn2");
    ty_tail(m, S_T_STR, "bu_tys");
    ty_tail(m, S_T_BOOL, "bu_tyb");
    ty_tail(m, S_NULL, "bu_tyn");
    ty_tail(m, S_T_ARR, "bu_tya");
    ty_tail(m, S_T_DICT, "bu_tyd");
    ty_tail(m, S_T_FN, "bu_tyf");
    // —— 数值：首字符须 ASCII 数位（码点首字节同判——多字节高位必非 0x30..0x39）——
    m.label("bu_va");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_va1");
    die_static(m, MSG_VAL_ARGC);
    m.label("bu_va1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_va2");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_VAL_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_VAL_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_VAL_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_va2");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // StrObj*
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    // 审计修复：多字符曾静默取首字节（「12」→1）——单字符契约三端对齐
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "bu_va3");
    die_static(m, MSG_VAL_DIGIT);
    m.label("bu_va3");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r15, 16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'0' as i8);
    m.jcc(Cc::Lt, "bu_vad");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'9' as i8);
    m.jcc(Cc::Gt, "bu_vad");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), b'0' as i8);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_vad");
    die_static(m, MSG_VAL_DIGIT);
    // —— 拆行：\n 切分；空串→空数组。两相：数行→造段（降序填槽喂 rt_arr_new）——
    // 槽：[rbp-48]暂 [rbp-56]=段数 [rbp-64]=出写游标（排他顶） [rbp-72]=段起点 [rbp-80]=段长
    m.label("bu_ln");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ln1");
    die_static(m, MSG_LINES_ARGC);
    m.label("bu_ln1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ln2");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_LINES_TYPE));
    m.e.mov_r_imm32(R::rsi, MSG_LINES_TYPE.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_LINES_TYPE)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_ln2");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // StrObj*
    m.e.mov_r(R::r13, mem(R::r15, 8)); // 剩余
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Ne, "bu_ln3");
    m.e.mov_r_imm32(R::rdi, 0); // 空串 → 空数组
    m.e.mov_r(R::rsi, R::r14);
    m.call("rt_arr_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    m.label("bu_ln3");
    m.e.lea_r_m(R::r12, Mem::disp(R::r15, 16)); // 游标
    m.e.mov_r_imm32(R::rcx, 0); // 行数（无调用——寄存器安全）
    m.label("bu_lnc_lp");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_lnc_dn");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r12, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\n' as i8);
    m.jcc(Cc::Ne, "bu_lnc_s");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.label("bu_lnc_s");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r13), 1);
    m.jmp("bu_lnc_lp");
    m.label("bu_lnc_dn");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1); // 段数
                                                       // D065 行界律：尾终止符不产空行——末字节为 \n 时段数减一
                                                       // （r12 此时已到源尾，末字节 = [r12-1]；空串已在上游分支处理）
    m.e.mov_r8_rm8(R::rax, mem(R::r12, -1));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\n' as i8);
    m.jcc(Cc::Ne, "bu_lnc_nt");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.label("bu_lnc_nt");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rcx);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "bl");
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax); // 出写排他顶
    m.e.mov_rm_r(mem(R::rbp, -64), R::r10);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 16);
    m.e.mov_rm_r(mem(R::rbp, -48), R::r10); // &elem0（rt_arr_new 降序源——游标尾≠elem0，M4-13）
    m.e.lea_r_m(R::r10, Mem::disp(R::r15, 16));
    m.e.mov_rm_r(mem(R::rbp, -72), R::r10); // 段起点
    m.e.lea_r_m(R::r12, Mem::disp(R::r15, 16)); // 游标重置
    m.e.mov_r(R::r13, mem(R::r15, 8)); // 剩余重置
    m.label("bu_ln_lp");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_ln_last");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r12, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\n' as i8);
    m.jcc(Cc::Eq, "bu_ln_cut");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r13), 1);
    m.jmp("bu_ln_lp");
    m.label("bu_ln_cut");
    m.e.mov_r(R::rdi, R::r12);
    m.e.alu_r_rm(AluOp::Sub, R::rdi, mem(R::rbp, -72)); // 段长
    m.e.mov_rm_r(mem(R::rbp, -80), R::rdi);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, mem(R::rbp, -72));
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.call("rt_memcpy");
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -64), 16);
    m.e.mov_r(R::r10, mem(R::rbp, -64));
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax);
    m.e.mov_r(R::r11, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 16);
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.e.lea_r_m(R::r10, Mem::disp(R::r12, 1)); // 新段起点
    m.e.mov_rm_r(mem(R::rbp, -72), R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1); // 越过 \n
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r13), 1);
    m.jmp("bu_ln_lp");
    m.label("bu_ln_last");
    m.e.mov_r(R::rdi, R::r15);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 16);
    m.e.mov_r(R::r10, mem(R::r15, 8));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10); // 尾后指针
    m.e.alu_r_rm(AluOp::Sub, R::rdi, mem(R::rbp, -72)); // 末段长
                                                        // D065：末段长为 0 只可能因尾终止符（段数已计减）→ 不再产空行
    m.e.test_rm_r(OpRm::Reg(R::rdi), R::rdi);
    m.jcc(Cc::Eq, "bu_ln_arr");
    m.e.mov_rm_r(mem(R::rbp, -80), R::rdi);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, mem(R::rbp, -72));
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.call("rt_memcpy");
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -64), 16);
    m.e.mov_r(R::r10, mem(R::rbp, -64));
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax);
    m.e.mov_r(R::r11, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 16);
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.label("bu_ln_arr");
    m.e.mov_r(R::rdi, mem(R::rbp, -56)); // 段数
    m.e.mov_r(R::rsi, mem(R::rbp, -48)); // &elem0（降序源——M4-7 契约）
    m.call("rt_arr_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    // —— 列：变参构造（实参槽本就降序——直喂 rt_arr_new；零参合法）——
    m.label("bu_li");
    m.e.mov_r(R::rdi, R::r13); // argc
    m.e.mov_r(R::rsi, R::r14); // args 基址
    m.call("rt_arr_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    // —— 时钟：epoch 秒浮点（clock_gettime(CLOCK_REALTIME)；VM secs_f64 同式）——
    m.label("bu_ck");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_ck0");
    die_static(m, MSG_CK_ARGC);
    m.label("bu_ck0");
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -64)); // *timespec（16 对齐槽）
    m.e.mov_r_imm32(R::rdi, 0); // CLOCK_REALTIME（clk_id 在 rdi——M4-14：勿与 rt_write 习惯串台）
    m.e.mov_r_imm32(R::rax, 228); // clock_gettime
    m.e.syscall();
    m.e.mov_r(R::r10, mem(R::rbp, -64)); // tv_sec
    m.e.cvtsi2sd(X::x0, R::r10);
    m.e.mov_r(R::r10, mem(R::rbp, -56)); // tv_nsec
    m.e.cvtsi2sd(X::x1, R::r10);
    m.e.mov_r_imm64(R::r10, 1e9f64.to_bits());
    m.e.movq_x_r(X::x2, R::r10);
    m.e.divsd(X::x1, X::x2);
    m.e.addsd(X::x0, X::x1);
    m.e.movq_r_x(R::r10, X::x0);
    m.e.mov_r(R::rdx, R::r10);
    m.e.mov_r_imm32(R::rax, TAG_FLT as i32);
    m.jmp("bu_done");
    // —— M4d 六内置：IO/随机族（syscall 直落；安全边界＝模拟器虚拟 FS／真机沙箱）——
    // 写文件：open(O_WRONLY|O_CREAT|O_TRUNC, 0644) → write → close（D047：\n 原样）
    m.label("bu_wf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_wf2");
    die_static(m, MSG_WF_ARGC);
    m.label("bu_wf2");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_wf3");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_WF_NAME));
    m.e.mov_r_imm32(R::rsi, MSG_WF_NAME.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_WF_NAME)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_wf3");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_wf4");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_WF_CONT));
    m.e.mov_r_imm32(R::rsi, MSG_WF_CONT.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_WF_CONT)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_wf4");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // 名 StrObj*
    m.e.mov_r(R::r13, mem(R::r14, -8)); // 内容 StrObj*
                                        // D091：路径内部 NUL 先拒（否则 open 会静默截断到第一个 NUL）
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_wf_path_ok");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_wf_path_ok");
    // 文件名 NUL 终结（写穿修 2026-11-01）：open 以 C 串读名——StrObj 字节无
    // NUL，len%16==0 时垫零缺失→内核扫描越名界（垃圾名＝自家内容缓冲首字节
    // 实证：elf2_comp.elf.p1+ELF 头 7B）。草稿＝str_new(len+1)（新 bump 地恒
    // 零→[len] 即 NUL）＋memcpy 名字节；rdi＝草稿。四 open 点同修。
    m.e.mov_r(R::rdi, mem(R::r15, 8)); // 名字节长
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new"); // rax＝草稿 bytes（len+1——新地恒零）
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // dst＝草稿
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16)); // src＝名字节
    m.e.mov_r(R::rdx, mem(R::r15, 8)); // 名字节长
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // open 路径＝NUL 终结名
    m.e.mov_r_imm32(R::rsi, 0x241); // O_WRONLY|O_CREAT|O_TRUNC
    m.e.mov_r_imm32(R::rdx, 0x1A4); // 0644
    m.e.mov_r_imm32(R::rax, 2); // open
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_wf_fail");
    m.e.mov_r(R::r12, R::rax); // fd
                               // D091：write 可能短写/失败——循环到全部写完；close 错误也显式报错
    m.e.lea_r_m(R::r14, Mem::disp(R::r13, 16)); // 内容游标
    m.e.mov_r(R::r15, mem(R::r13, 8)); // 剩余长度
    m.label("bu_wf_wl");
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Eq, "bu_wf_close");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r14);
    m.e.mov_r(R::rdx, R::r15);
    m.e.mov_r_imm32(R::rax, 1); // write
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Gt, "bu_wf_wok");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -4); // EINTR
    m.jcc(Cc::Eq, "bu_wf_wl");
    // D098：write 非恢复错误先 close——fd 已 open，die 可被 接住（曾累积泄漏 fd）
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r_imm32(R::rax, 3); // close
    m.e.syscall();
    m.jmp("bu_wf_fail");
    m.label("bu_wf_wok");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r14), R::rax);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r15), R::rax);
    m.jmp("bu_wf_wl");
    m.label("bu_wf_close");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r_imm32(R::rax, 3); // close
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_wf_fail");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");
    m.label("bu_wf_fail");
    die_static(m, MSG_WF_FAIL);
    // 读文件：open(O_RDONLY) → fstat 定长提示 → 动态 read 到 EOF → close →
    // D090 严格 UTF-8 → CRLF 归一（\r\n→\n、孤立 \r→\n）→ 新 StrObj
    // 槽：[rbp-48]=读位/终长 [rbp-56]=段长（跨 str_new）
    m.label("bu_rf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_rf2");
    die_static(m, MSG_RF_ARGC);
    m.label("bu_rf2");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rf3");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_RF_NAME));
    m.e.mov_r_imm32(R::rsi, MSG_RF_NAME.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_RF_NAME)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_rf3");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // 名
                                       // D091：路径内部 NUL 先拒
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rf_path_ok");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_rf_path_ok");
    // NUL 终结草稿（写穿修——四 open 点同修，见 bu_wf 注）
    m.e.mov_r(R::rdi, mem(R::r15, 8)); // 名字节长
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new"); // rax＝草稿 bytes（len+1——新地恒零）
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // dst＝草稿
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16)); // src＝名字节
    m.e.mov_r(R::rdx, mem(R::r15, 8)); // 名字节长
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // open 路径＝NUL 终结名
    m.e.mov_r_imm32(R::rsi, 0); // O_RDONLY
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, 2);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rf_fail");
    m.e.mov_r(R::r12, R::rax); // fd
    m.e.mov_r_imm32(R::rdi, 152); // struct stat 余量
    bump_block(m, "fs");
    m.e.mov_r(R::r13, R::rax); // stat 缓冲
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r_imm32(R::rax, 5); // fstat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rf_fail");
    // D091：st_size 只作初始容量提示，不能当真实长度——/proc 等虚拟文件
    // 报 0，普通文件也可能在读中增长/截断。读到 EOF 为准，满则倍增搬运。
    m.e.mov_r(R::r14, mem(R::r13, 48)); // st_size
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Gt, "bu_rf_sz");
    m.e.mov_r_imm32(R::r14, 8192);
    m.label("bu_rf_sz");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r14), 8192);
    m.jcc(Cc::Ae, "bu_rf_alloc");
    m.e.mov_r_imm32(R::r14, 8192);
    m.label("bu_rf_alloc");
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 内容缓冲
    m.e.alu_r_rm(AluOp::Xor, R::r13, OpRm::Reg(R::r13)); // 已读
    m.label("bu_rf_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r13), R::r14);
    m.jcc(Cc::B, "bu_rf_read");
    m.e.alu_r_rm(AluOp::Add, R::r14, OpRm::Reg(R::r14));
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Eq, "bu_rf_fail");
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_str_new");
    m.e.mov_r(R::r10, R::rax);
    m.e.mov_r(R::rdi, R::r10);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r(R::rdx, R::r13);
    m.call("rt_memcpy");
    m.e.mov_r(R::r15, R::r10);
    m.jmp("bu_rf_lp");
    m.label("bu_rf_read");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r13);
    m.e.mov_r(R::rdx, R::r14);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r13);
    m.e.mov_r_imm32(R::rax, 0); // read
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Gt, "bu_rf_got");
    m.jcc(Cc::Eq, "bu_rf_dn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -4); // EINTR
    m.jcc(Cc::Eq, "bu_rf_read");
    m.jmp("bu_rf_fail");
    m.label("bu_rf_got");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r13), R::rax);
    m.jmp("bu_rf_lp");
    m.label("bu_rf_dn");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r_imm32(R::rax, 3); // close
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rf_fail");
    // D090：读侧严格 UTF-8（与 VM String::from_utf8 同判；手册 §11.1 承诺）
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rf_u8ok");
    die_static(m, MSG_RF_UTF8);
    m.label("bu_rf_u8ok");
    // CRLF 归一（游标压缩：r12=出写、rsi=读游标、rdx=终点——无变址寻址房规）
    m.e.mov_r(R::r12, R::r15);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r(R::rdx, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::r13);
    m.label("bu_rf_nl");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rsi), R::rdx);
    m.jcc(Cc::Ae, "bu_rf_fin");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rsi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\r' as i8);
    m.jcc(Cc::Ne, "bu_rf_cp");
    m.e.mov_r_imm32(R::rax, b'\n' as i32);
    m.e.mov_rm8_r8(mem(R::r12, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rsi), R::rdx);
    m.jcc(Cc::Ae, "bu_rf_fin");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rsi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\n' as i8);
    m.jcc(Cc::Ne, "bu_rf_nl"); // 非 \n 仍待处理（rsi 已越过 \r）——回环重读
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1); // \r\n 成对——\n 让位
    m.jmp("bu_rf_nl");
    m.label("bu_rf_cp");
    m.e.mov_rm8_r8(mem(R::r12, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.jmp("bu_rf_nl");
    m.label("bu_rf_fin");
    m.e.mov_r(R::rdi, R::r12);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdi), R::r15); // 终长
    m.e.mov_rm_r(mem(R::rbp, -48), R::rdi);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r(R::rdx, mem(R::rbp, -48));
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_rf_fail");
    die_static(m, MSG_RF_FAIL);
    // 参数表：argv[1..] → 文字数组（_start 已捕获 argc/argv 到 bss）
    // 槽：[rbp-48]=出写游标 [rbp-56]=串长 [rbp-64]=&elem0 [rbp-72]=n
    m.label("bu_ar");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_ar0");
    die_static(m, MSG_AR_ARGC);
    m.label("bu_ar0");
    m.mov_r_sym(R::r10, DataSym::Argc);
    m.e.mov_r(R::r12, mem(R::r10, 0));
    m.mov_r_sym(R::r10, DataSym::Argv);
    m.e.mov_r(R::r13, mem(R::r10, 0));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r12), 1); // n（跳过 argv[0]）
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Gt, "bu_ar_n");
    m.e.mov_r_imm32(R::rdi, 0); // 零参 → 空数组
    m.e.mov_r(R::rsi, R::r14);
    m.call("rt_arr_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    m.label("bu_ar_n");
    m.e.mov_rm_r(mem(R::rbp, -72), R::r12); // n 落槽（循环计数让位）
    m.e.mov_r(R::rdi, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "aa");
    m.e.mov_r(R::r15, R::rax);
    m.e.mov_r(R::rcx, mem(R::rbp, -72));
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r15), R::rcx); // 排他顶
    m.e.mov_rm_r(mem(R::rbp, -48), R::r15);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r15), 16);
    m.e.mov_rm_r(mem(R::rbp, -64), R::r15); // &elem0
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r13), 8); // argv[1] 起步
    m.label("bu_ar_lp");
    m.e.mov_r(R::r12, mem(R::rbp, -72));
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Eq, "bu_ar_fin");
    m.e.mov_r(R::r14, mem(R::r13, 0)); // c 串（r14 已退役）
    m.e.mov_r(R::r10, R::r14);
    m.label("bu_ar_sl");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r10, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_ar_sdn");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("bu_ar_sl");
    m.label("bu_ar_sdn");
    m.e.mov_r(R::rdx, R::r10);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r14); // len
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdx);
    m.e.mov_r(R::rdi, R::rdx);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, R::r14);
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.call("rt_memcpy");
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -48), 16);
    m.e.mov_r(R::r10, mem(R::rbp, -48));
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax);
    m.e.mov_r(R::rcx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 16);
    m.e.mov_rm_r(mem(R::r10, 8), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r13), 8);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -72), 1);
    m.jmp("bu_ar_lp");
    m.label("bu_ar_fin");
    m.mov_r_sym(R::r10, DataSym::Argc);
    m.e.mov_r(R::rdi, mem(R::r10, 0));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdi), 1); // n（重取）
    m.e.mov_r(R::rsi, mem(R::rbp, -64));
    m.call("rt_arr_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    // 读行：read(0) 逐字节至 \n/EOF；去尾 \r；空行→空文字；EOF 显式停（D065）
    // D087：倍增缓冲（4KB 起）——容量入 [rbp-48]，不放寄存器（syscall 恒覆写 r11）
    // r8=缓冲 r9=长度 r10=新块；rsi=缓冲+长度
    m.label("bu_rl");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_rl0");
    die_static(m, MSG_RL_ARGC);
    m.label("bu_rl0");
    m.e.mov_r_imm32(R::rdi, 4096);
    m.call("rt_str_new");
    m.e.mov_r(R::r8, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rax, 4096);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.label("bu_rl_lp");
    m.e.mov_r_imm32(R::rdi, 0); // stdin
    m.e.mov_r(R::rsi, R::r8);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r9);
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rl_fail");
    m.jcc(Cc::Eq, "bu_rl_eof"); // EOF（空行与 EOF 在此分道）
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rsi, 0)); // 刚读入字节（rsi 经 syscall 保留）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\n' as i8);
    m.jcc(Cc::Eq, "bu_rl_fin");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.e.mov_r(R::r11, mem(R::rbp, -48)); // syscall 覆写 r11——每轮重取容量
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::r11);
    m.jcc(Cc::B, "bu_rl_lp");
    // 满：容量加倍 → 新块 → 搬运（rt_str_new/rt_memcpy 不碰 r8/r9/r10）
    m.e.alu_r_rm(AluOp::Add, R::r11, OpRm::Reg(R::r11));
    m.e.mov_rm_r(mem(R::rbp, -48), R::r11);
    m.e.mov_r(R::rdi, R::r11);
    m.call("rt_str_new");
    m.e.mov_r(R::r10, R::rax);
    m.e.mov_r(R::rdi, R::r10);
    m.e.mov_r(R::rsi, R::r8);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.mov_r(R::r8, R::r10);
    m.jmp("bu_rl_lp");
    m.label("bu_rl_eof");
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Ne, "bu_rl_fin");
    die_static(m, MSG_RL_EOF);
    m.label("bu_rl_fin");
    // D090：严格 UTF-8（VM read_line 对非法字节报「读行失败」）
    m.e.mov_r(R::rdi, R::r8);
    m.e.mov_r(R::rsi, R::r9);
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rl_u8ok");
    die_static(m, MSG_RL_FAIL);
    m.label("bu_rl_u8ok");
    m.label("bu_rl_tr"); // 去尾 \r（可多个）
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "bu_rl_done");
    m.e.mov_r(R::rsi, R::r8);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r9);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rsi, -1));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\r' as i8);
    m.jcc(Cc::Ne, "bu_rl_done");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.jmp("bu_rl_tr");
    m.label("bu_rl_done");
    m.e.mov_r(R::r10, R::r8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 8);
    m.e.mov_rm_r(mem(R::r10, 0), R::r9); // 长度改写
    m.e.mov_r(R::rdx, R::r8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_rl_fail");
    die_static(m, MSG_RL_FAIL);
    // —— 标准输入（D065 流终律）：读 fd0 至 EOF；倍增缓冲（8KB 起）——
    m.label("bu_si");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_si0");
    die_static(m, MSG_STDIN_ARGC);
    m.label("bu_si0");
    m.e.mov_r_imm32(R::rdi, 8192);
    m.call("rt_str_new");
    m.e.mov_r(R::r8, R::rax); // 缓冲
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9)); // 已读
    m.e.mov_r_imm32(R::rax, 8192);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // D087 容量入槽：syscall 恒覆写 r11
    m.label("bu_si_lp");
    m.e.mov_r(R::r11, mem(R::rbp, -48));
    m.e.mov_r_imm32(R::rdi, 0); // fd 0
    m.e.mov_r(R::rsi, R::r8);
    m.e.alu_r_rm(AluOp::Add, R::rsi, R::r9);
    m.e.mov_r(R::rdx, R::r11);
    m.e.alu_r_rm(AluOp::Sub, R::rdx, R::r9);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_si_fail");
    m.jcc(Cc::Eq, "bu_si_fin");
    m.e.alu_r_rm(AluOp::Add, R::r9, R::rax);
    m.e.mov_r(R::r11, mem(R::rbp, -48)); // 重取（syscall 已覆写）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::r11);
    m.jcc(Cc::B, "bu_si_lp");
    // 满：容量加倍 → 新块 → 搬运（rt_str_new/rt_memcpy 不碰 r8/r9/r10）
    m.e.alu_r_rm(AluOp::Add, R::r11, OpRm::Reg(R::r11));
    m.e.mov_rm_r(mem(R::rbp, -48), R::r11);
    m.e.mov_r(R::rdi, R::r11);
    m.call("rt_str_new");
    m.e.mov_r(R::r10, R::rax);
    m.e.mov_r(R::rdi, R::r10);
    m.e.mov_r(R::rsi, R::r8);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.mov_r(R::r8, R::r10);
    m.jmp("bu_si_lp");
    m.label("bu_si_fin");
    // D090：严格 UTF-8（与 VM String::from_utf8 同判）
    m.e.mov_r(R::rdi, R::r8);
    m.e.mov_r(R::rsi, R::r9);
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_si_u8ok");
    die_static(m, MSG_SI_UTF8);
    m.label("bu_si_u8ok");
    // D047 读侧归一（原地压缩）：\r\n → \n；孤立 \r → \n
    // r10=读游标 rcx=写游标 r11=尾；无调用，寄存器安全
    m.e.mov_r(R::r10, R::r8);
    m.e.mov_r(R::rcx, R::r8);
    m.e.mov_r(R::r11, R::r8);
    m.e.alu_r_rm(AluOp::Add, R::r11, R::r9);
    m.label("bu_si_nl");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r11);
    m.jcc(Cc::Ae, "bu_si_nf");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r10, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\r' as i8);
    m.jcc(Cc::Ne, "bu_si_np");
    // 是回车符：看下一个是否换行符

    m.e.mov_r(R::rdx, R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::r11);
    m.jcc(Cc::Ae, "bu_si_n1");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdx, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), b'\n' as i8);
    m.jcc(Cc::Eq, "bu_si_n2");
    m.label("bu_si_n1"); // 孤立回车符 → 换行符

    m.e.mov_r_imm32(R::rax, b'\n' as i32);
    m.e.mov_rm8_r8(mem(R::rcx, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("bu_si_nl");
    m.label("bu_si_n2"); // 回车＋换行 → 只写换行，跨两步
    m.e.mov_r_imm32(R::rax, b'\n' as i32);
    m.e.mov_rm8_r8(mem(R::rcx, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 2);
    m.jmp("bu_si_nl");
    m.label("bu_si_np"); // 普通字节
    m.e.mov_rm8_r8(mem(R::rcx, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("bu_si_nl");
    m.label("bu_si_nf");
    m.e.mov_r(R::r9, R::rcx);
    m.e.alu_r_rm(AluOp::Sub, R::r9, R::r8); // 新长度
    m.e.mov_r(R::r10, R::r8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 8);
    m.e.mov_rm_r(mem(R::r10, 0), R::r9); // 长度改写
    m.e.mov_r(R::rdx, R::r8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_si_fail");
    die_static(m, MSG_STDIN_FAIL);
    // 设种子：整数；0 → 1（builtins.rs 同形）
    m.label("bu_sd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_sd2");
    die_static(m, MSG_SEED_ARGC);
    m.label("bu_sd2");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_sd3");
    // 严查收窄（2026-10-28）：BIG 按 VM 设种子 的 to_u64 语义——非负且 ≤2^64−1
    //（norm 形 nlimbs≤2）即受，负/更大 → die 需要整数（Small 负数回绕两形同构）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_sdbig");
    die_static(m, MSG_SEED_TYPE);
    m.label("bu_sdbig");
    m.e.mov_r(R::rdi, mem(R::r14, 8)); // BigObj*
    m.e.mov_r(R::rax, mem(R::rdi, BIG_SIGN));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Eq, "bu_sdbp");
    die_static(m, MSG_SEED_TYPE);
    m.label("bu_sdbp");
    m.e.mov_r(R::rcx, mem(R::rdi, BIG_N));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
    m.jcc(Cc::Be, "bu_sdbv");
    die_static(m, MSG_SEED_TYPE);
    m.label("bu_sdbv");
    m.e.mov_r32_rm32(R::rax, mem(R::rdi, 16)); // limb0（清高 32——房规）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
    m.jcc(Cc::B, "bu_sdbgo");
    m.e.mov_r32_rm32(R::r11, mem(R::rdi, 20)); // limb1
    m.e.shl_rm_imm8(OpRm::Reg(R::r11), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r11);
    m.label("bu_sdbgo");
    m.e.mov_rm_r(mem(R::r14, 8), R::rax); // u64 写回 payload → 落入 0→1 序言
    m.jmp("bu_sd3");
    m.label("bu_sd3");
    m.e.mov_r(R::rax, mem(R::r14, 8));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_sd4");
    m.e.mov_r_imm32(R::rax, 1);
    m.label("bu_sd4");
    m.mov_r_sym(R::r10, DataSym::Seed);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax);
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");
    // 随机：LCG 逐位复刻（s==0→金种子；wrapping 乘加；v = lo + s % range）
    m.label("bu_rd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_rd2");
    die_static(m, MSG_RND_ARGC);
    m.label("bu_rd2");
    m.e.mov_r(R::rax, mem(R::r14, 0)); // args[0].tag（二参布局——段 是三参勿串台）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_rd3");
    // 严查收窄（2026-10-28）：BIG 能收 i64 即受（VM Int 臂 to_i64 同判——含负值；
    // 收不得 die 与非数同文）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_rdb0");
    die_static(m, MSG_RND_LO);
    m.label("bu_rdb0");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.call("rt_big_to_i64");
    m.e.mov_rm_r(mem(R::r14, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "bu_rd3");
    die_static(m, MSG_RND_LO);
    m.label("bu_rd3");
    m.e.mov_r(R::rax, mem(R::r14, -16)); // args[1].tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_rd4");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_rdb1");
    die_static(m, MSG_RND_HI);
    m.label("bu_rdb1");
    m.e.mov_r(R::rdi, mem(R::r14, -8));
    m.call("rt_big_to_i64");
    m.e.mov_rm_r(mem(R::r14, -8), R::r11);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "bu_rd4");
    die_static(m, MSG_RND_HI);
    m.label("bu_rd4");
    m.e.mov_r(R::r12, mem(R::r14, 8)); // lo
    m.e.mov_r(R::r13, mem(R::r14, -8)); // hi
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r12), R::r13);
    m.jcc(Cc::Le, "bu_rd5");
    die_static(m, MSG_RND_RANGE);
    m.label("bu_rd5");
    m.e.mov_r(R::rdx, R::r13);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r12);
    // 0.x 台账清偿（2026-11-01）：范围回绕曾 div 0 SIGFPE（lo=MIN/hi=MAX 级）——
    // Sub/Add 两条 OF 即 span 溢出面（span≥0 恒成立——lo≤hi 已判），显式 die
    // 与 VM checked_sub 同文（builtins.rs 随机臂同改）
    m.jcc(Cc::O, "bu_rd_die");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1); // range
    m.jcc(Cc::O, "bu_rd_die");
    // D215：拒绝采样消模偏置（builtins.rs 随机臂同序——保序列立法）。
    // 帧槽：−8 range／−16 bias＝2^64%range／−24 limit＝2^64−bias。
    m.e.mov_rm_r(mem(R::rbp, -8), R::rdx); // range
    m.e.mov_r(R::rcx, R::rdx); // rcx = range
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rcx); // rax = 2^64 − range
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.div_rm(OpRm::Reg(R::rcx)); // rdx = bias（(2^64−range)%range＝2^64%range）
    m.e.mov_rm_r(mem(R::rbp, -16), R::rdx); // bias
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rdx); // rax = limit
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax); // limit
    m.label("bu_rdL");
    m.mov_r_sym(R::r10, DataSym::Seed);
    m.e.mov_r(R::rax, mem(R::r10, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rd6");
    m.e.mov_r_imm64(R::rax, LCG_GOLDEN);
    m.label("bu_rd6");
    m.e.mov_r_imm64(R::r10, LCG_MUL);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r10));
    m.e.mov_r_imm64(R::r10, LCG_ADD);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.mov_r_sym(R::r10, DataSym::Seed);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax); // 存种子；rax = x
    m.e.mov_r(R::r10, mem(R::rbp, -16)); // bias
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "bu_rdA"); // bias==0（2 的幂）不拒绝
    m.e.mov_r(R::r10, mem(R::rbp, -24)); // limit
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
    m.jcc(Cc::Ae, "bu_rdL"); // x≥limit（无符号）→ 重抽
    m.label("bu_rdA");
    m.e.mov_r(R::rcx, mem(R::rbp, -8)); // range
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.div_rm(OpRm::Reg(R::rcx)); // rdx = 余数（无符号——VM u64 % 同形）
    m.e.mov_r(R::rax, R::r12);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rdx);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_rd_die");
    die_static(m, MSG_RND_SPAN);
    // —— M9b 字符串家族八臂 ——
    // 惯例：Val STR 载荷＝StrObj*（rc@0 len@8 bytes@16）；rt_str_new 返 bytes
    // 指针——存槽/返回前 −16 回 obj。下标码点序（rt_cp_count_n）；子串扫描
    // 共用 rt_memfind（字节级左扫——续字节不等于码点首字节 ⇒ 步进安全）。
    // —— 查找(串, 子串) → Int 码点下标 / -1（空子串 → 0）——
    m.label("bu_fd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_fd1");
    die_static(m, MSG_FD_ARGC);
    m.label("bu_fd1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_fd2");
    die_typ_static(m, MSG_FD_A, R::rax);
    m.label("bu_fd2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_fd3");
    die_typ_static(m, MSG_FD_B, R::rax);
    m.label("bu_fd3");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // hay obj
    m.e.mov_r(R::r12, mem(R::r14, -8)); // ned obj
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, 16));
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax); // hay ptr
    m.e.mov_r(R::rax, mem(R::r15, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax); // hay len
    m.e.lea_r_m(R::rax, Mem::disp(R::r12, 16));
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax); // ned ptr
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // ned len
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Ne, "bu_fd4");
    m.e.mov_r_imm32(R::rdx, 0); // 空子串 → 0
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_fd4");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.mov_r(R::rsi, mem(R::rbp, -24));
    m.e.mov_r(R::rdx, mem(R::rbp, -32));
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_r_imm32(R::r8, 0);
    m.call("rt_memfind"); // rax = 字节偏移 / −1
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -1);
    m.jcc(Cc::Ne, "bu_fd5");
    m.e.mov_r_imm32(R::rdx, -1);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_fd5");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.mov_r(R::rsi, R::rax); // 命中前字节前缀
    m.call("rt_cp_count_n"); // → 码点下标
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    // —— 切分(串, 分隔符) → 数组（空段保留；不在 → [整串]；空分隔符 → die）——
    m.label("bu_sp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_sp1");
    die_static(m, MSG_SP_ARGC);
    m.label("bu_sp1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_sp2");
    die_typ_static(m, MSG_SP_A, R::rax);
    m.label("bu_sp2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_sp3");
    die_typ_static(m, MSG_SP_B, R::rax);
    m.label("bu_sp3");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.mov_r(R::r12, mem(R::r14, -8));
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, 16));
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax);
    m.e.mov_r(R::rax, mem(R::r15, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.lea_r_m(R::rax, Mem::disp(R::r12, 16));
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Ne, "bu_spc0");
    die_static(m, MSG_SP_EMPTY);
    // 数一遍（非重叠左扫——Rust split 同式）
    m.label("bu_spc0");
    m.e.alu_r_rm(AluOp::Xor, R::r12, OpRm::Reg(R::r12)); // o
    m.e.alu_r_rm(AluOp::Xor, R::r13, OpRm::Reg(R::r13)); // cnt
    m.label("bu_spc1");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r12);
    m.e.mov_r(R::rsi, mem(R::rbp, -24));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -32));
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_r_imm32(R::r8, 0);
    m.call("rt_memfind");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -1);
    m.jcc(Cc::Eq, "bu_spc2");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r13), 1);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r12), R::rax);
    m.e.alu_r_rm(AluOp::Add, R::r12, mem(R::rbp, -40));
    m.jmp("bu_spc1");
    m.label("bu_spc2");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r13), 1); // 段数
    m.e.mov_rm_r(mem(R::rbp, -56), R::r13);
    m.e.mov_r(R::rdi, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "sp");
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -64), R::r10); // 出写排他顶
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 16);
    m.e.mov_rm_r(mem(R::rbp, -48), R::r10); // 游标（终形＝&elem0）
    m.e.alu_r_rm(AluOp::Xor, R::r12, OpRm::Reg(R::r12)); // o 重置
    m.label("bu_spf");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r12);
    m.e.mov_r(R::rsi, mem(R::rbp, -24));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -32));
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_r_imm32(R::r8, 0);
    m.call("rt_memfind");
    m.e.mov_r(R::r11, R::rax);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r11), -1);
    m.jcc(Cc::Eq, "bu_spl");
    m.e.mov_r(R::rdi, R::r11);
    m.e.mov_rm_r(mem(R::rbp, -80), R::rdi); // 段长
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.call("rt_memcpy");
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -64), 16);
    m.e.mov_r(R::r10, mem(R::rbp, -64));
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax);
    m.e.mov_r(R::r11, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 16);
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.e.alu_r_rm(AluOp::Add, R::r12, mem(R::rbp, -80)); // o += 段长
    m.e.alu_r_rm(AluOp::Add, R::r12, mem(R::rbp, -40)); // o += 分隔符长
    m.jmp("bu_spf");
    m.label("bu_spl");
    m.e.mov_r(R::rdi, mem(R::rbp, -24));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdi), R::r12); // 末段长（可为 0）
    m.e.mov_rm_r(mem(R::rbp, -80), R::rdi);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.call("rt_memcpy");
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -64), 16);
    m.e.mov_r(R::r10, mem(R::rbp, -64));
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r10, 0), R::rax);
    m.e.mov_r(R::r11, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 16);
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.e.mov_r(R::rdi, mem(R::rbp, -56)); // 段数
    m.e.mov_r(R::rsi, mem(R::rbp, -48)); // &elem0
    m.call("rt_arr_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    // —— 替换(串, 旧, 新) → 新串（全局左扫不重叠；旧空 → die）——
    m.label("bu_rp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::Eq, "bu_rp1");
    die_static(m, MSG_RP_ARGC);
    m.label("bu_rp1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rp2");
    die_typ_static(m, MSG_RP_A, R::rax);
    m.label("bu_rp2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rp3");
    die_typ_static(m, MSG_RP_B, R::rax);
    m.label("bu_rp3");
    m.e.mov_r(R::rax, mem(R::r14, -32));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rp4");
    die_typ_static(m, MSG_RP_C, R::rax);
    m.label("bu_rp4");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // hay obj
    m.e.mov_r(R::r12, mem(R::r14, -8)); // old obj
    m.e.mov_r(R::r13, mem(R::r14, -24)); // rep obj
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, 16));
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax);
    m.e.mov_r(R::rax, mem(R::r15, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.lea_r_m(R::rax, Mem::disp(R::r12, 16));
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.lea_r_m(R::rax, Mem::disp(R::r13, 16));
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r(R::rax, mem(R::r13, 8));
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbp, -40), 0); // 旧串长为 0 → die
    m.jcc(Cc::Ne, "bu_rpc0");
    die_static(m, MSG_RP_EMPTY);
    m.label("bu_rpc0");
    m.e.alu_r_rm(AluOp::Xor, R::r12, OpRm::Reg(R::r12)); // o
    m.e.alu_r_rm(AluOp::Xor, R::r13, OpRm::Reg(R::r13)); // cnt
    m.label("bu_rpc1");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r12);
    m.e.mov_r(R::rsi, mem(R::rbp, -24));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -32));
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_r_imm32(R::r8, 0);
    m.call("rt_memfind");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -1);
    m.jcc(Cc::Eq, "bu_rpc2");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r13), 1);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r12), R::rax);
    m.e.alu_r_rm(AluOp::Add, R::r12, mem(R::rbp, -40));
    m.jmp("bu_rpc1");
    m.label("bu_rpc2");
    // L = hlen − cnt×olen + cnt×rlen（构造保证 ≥ 0）
    m.e.mov_r(R::rax, R::r13);
    m.e.imul_r_rm(R::rax, mem(R::rbp, -40));
    m.e.mov_r(R::r11, R::rax);
    m.e.mov_r(R::rax, R::r13);
    m.e.imul_r_rm(R::rax, mem(R::rbp, -64));
    m.e.mov_r(R::rdi, mem(R::rbp, -24));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdi), R::r11);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rax);
    m.call("rt_str_new"); // rax = bytes（长度 L）
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax); // 基址
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // 出写游标
    m.e.alu_r_rm(AluOp::Xor, R::r12, OpRm::Reg(R::r12)); // o
    m.label("bu_rpf");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r12);
    m.e.mov_r(R::rsi, mem(R::rbp, -24));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -32));
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_r_imm32(R::r8, 0);
    m.call("rt_memfind");
    m.e.mov_r(R::r11, R::rax);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r11), -1);
    m.jcc(Cc::Eq, "bu_rpl");
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, R::r11); // 命中前 m 字节
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, mem(R::rbp, -88), R::r11);
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.e.mov_r(R::rdx, mem(R::rbp, -64));
    m.call("rt_memcpy"); // 写新串
    m.e.mov_r(R::rax, mem(R::rbp, -88));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -64));
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r12), R::r11);
    m.e.alu_r_rm(AluOp::Add, R::r12, mem(R::rbp, -40));
    m.jmp("bu_rpf");
    m.label("bu_rpl");
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, mem(R::rbp, -24));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r12); // 尾段（可为 0）
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, mem(R::rbp, -72));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    // —— 去空白(串) → 串（两侧 ASCII 空白；中间不动）——
    m.label("bu_tm");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_tm1");
    die_static(m, MSG_TM_ARGC);
    m.label("bu_tm1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_tm2");
    die_typ_static(m, MSG_TM_A, R::rax);
    m.label("bu_tm2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, 16));
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax);
    m.e.mov_r(R::rax, mem(R::r15, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::r12, OpRm::Reg(R::r12)); // 起
    m.label("bu_tms");
    m.e.alu_r_rm(AluOp::Cmp, R::r12, mem(R::rbp, -24));
    m.jcc(Cc::Ae, "bu_tme");
    m.e.mov_r(R::r11, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r12);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.call("rt_isws");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_tme");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1);
    m.jmp("bu_tms");
    m.label("bu_tme");
    m.e.mov_r(R::r13, mem(R::rbp, -24)); // 止（从尾回退）
    m.label("bu_tmw");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r13), R::r12);
    m.jcc(Cc::Be, "bu_tmb");
    m.e.mov_r(R::r11, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r13);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r11, -1));
    m.call("rt_isws");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_tmb");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r13), 1);
    m.jmp("bu_tmw");
    m.label("bu_tmb");
    m.e.mov_r(R::rdi, R::r13);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdi), R::r12); // 结果长
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r12);
    m.e.mov_r(R::rdx, R::r13);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r12);
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    // —— 大写/小写(串) → 串（ASCII 域；多字节序列字节 ≥0x80 不受影响）——
    m.label("bu_up");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_up1");
    die_static(m, MSG_UP_ARGC);
    m.label("bu_up1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_up2");
    die_typ_static(m, MSG_UP_A, R::rax);
    m.label("bu_up2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.mov_r(R::r13, mem(R::r15, 8)); // 字节长
    m.e.mov_r(R::rdi, R::r13);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax); // 出写
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // i
    m.label("bu_upl");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r13);
    m.jcc(Cc::Ae, "bu_upd");
    m.e.mov_r(R::r11, R::r15);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 16);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x61);
    m.jcc(Cc::B, "bu_upk");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x7A);
    m.jcc(Cc::A, "bu_upk");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 0x20);
    m.label("bu_upk");
    m.e.mov_r(R::r11, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.mov_rm8_r8(mem(R::r11, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("bu_upl");
    m.label("bu_upd");
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_lo");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_lo1");
    die_static(m, MSG_LO_ARGC);
    m.label("bu_lo1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_lo2");
    die_typ_static(m, MSG_LO_A, R::rax);
    m.label("bu_lo2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.mov_r(R::r13, mem(R::r15, 8));
    m.e.mov_r(R::rdi, R::r13);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10));
    m.label("bu_lol");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r13);
    m.jcc(Cc::Ae, "bu_lod");
    m.e.mov_r(R::r11, R::r15);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 16);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x41);
    m.jcc(Cc::B, "bu_lok");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x5A);
    m.jcc(Cc::A, "bu_lok");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 0x20);
    m.label("bu_lok");
    m.e.mov_r(R::r11, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.mov_rm8_r8(mem(R::r11, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("bu_lol");
    m.label("bu_lod");
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    // —— 开头是(串, 前缀) / 结尾是(串, 后缀) → 真假 ——
    m.label("bu_sw");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_sw1");
    die_static(m, MSG_SW_ARGC);
    m.label("bu_sw1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_sw2");
    die_typ_static(m, MSG_SW_A, R::rax);
    m.label("bu_sw2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_sw3");
    die_typ_static(m, MSG_SW_B, R::rax);
    m.label("bu_sw3");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.mov_r(R::r12, mem(R::r14, -8));
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, 16));
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax);
    m.e.mov_r(R::rax, mem(R::r15, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.lea_r_m(R::rax, Mem::disp(R::r12, 16));
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::rbp, -24));
    m.jcc(Cc::A, "bu_swf");
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10));
    m.label("bu_swl");
    m.e.alu_r_rm(AluOp::Cmp, R::r10, mem(R::rbp, -40));
    m.jcc(Cc::Ae, "bu_swt");
    m.e.mov_r(R::r11, mem(R::rbp, -16));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.e.mov_r(R::r11, mem(R::rbp, -32));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Ne, "bu_swf");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("bu_swl");
    m.label("bu_swt");
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jmp("bu_done");
    m.label("bu_swf");
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jmp("bu_done");
    m.label("bu_ew");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_ew1");
    die_static(m, MSG_EW_ARGC);
    m.label("bu_ew1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ew2");
    die_typ_static(m, MSG_EW_A, R::rax);
    m.label("bu_ew2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ew3");
    die_typ_static(m, MSG_EW_B, R::rax);
    m.label("bu_ew3");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.mov_r(R::r12, mem(R::r14, -8));
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, 16));
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax);
    m.e.mov_r(R::rax, mem(R::r15, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.lea_r_m(R::rax, Mem::disp(R::r12, 16));
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rax, mem(R::r12, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::rbp, -24));
    m.jcc(Cc::A, "bu_ewf");
    // 基址 = hay + hlen − nlen
    m.e.mov_r(R::rax, mem(R::rbp, -16));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -24));
    m.e.alu_r_rm(AluOp::Sub, R::rax, mem(R::rbp, -40));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10));
    m.label("bu_ewl");
    m.e.alu_r_rm(AluOp::Cmp, R::r10, mem(R::rbp, -40));
    m.jcc(Cc::Ae, "bu_ewt");
    m.e.mov_r(R::r11, mem(R::rbp, -48));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    m.e.mov_r(R::r11, mem(R::rbp, -32));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Ne, "bu_ewf");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.jmp("bu_ewl");
    m.label("bu_ewt");
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jmp("bu_done");
    m.label("bu_ewf");
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jmp("bu_done");
    // —— 文转数(串) → 数（M9b-2：整数原生＝BIG 恒形——观测等价：打印/比较/算术
    // BIG 全路由；浮点＝语法扫描后显式缓付 die，随 M9b-3 正确舍入算法转正）——
    m.label("bu_tn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_tn1");
    die_static(m, MSG_TN_ARGC);
    m.label("bu_tn1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_tn2");
    die_typ_static(m, MSG_TN_A, R::rax);
    m.label("bu_tn2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16)); // bytes 指针（M4-8：mov 会把串字节当指针）
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.e.lea_r_m(R::rdx, Mem::disp(R::rbp, -128)); // out 7 槽 -128..-80（向下生长——槽位自基址向上排，M9b-1/-2 教训：基址过浅砸返回地址）
    m.call("rt_numscan");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_tn3");
    die_static(m, MSG_TN_BAD);
    m.label("bu_tn3");
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rbp, -128), 1); // kind==float（out[0]）
    m.jcc(Cc::Ne, "bu_tn4");
    // M9b-3：浮点 → rt_dec_f64（正确舍入——孪生 fltspec::dec_f64_spec 逐行同构）
    m.e.mov_r(R::rdi, mem(R::rbp, -112)); // 数字串（out[2]）
    m.e.mov_r(R::rsi, mem(R::rbp, -104)); // cnt（out[3]）
    m.e.mov_r(R::rdx, mem(R::rbp, -80)); // exp（out[6]）
    m.e.alu_r_rm(AluOp::Sub, R::rdx, mem(R::rbp, -96)); // e' = exp − frac（out[4]）
    m.e.mov_r(R::rcx, mem(R::rbp, -120)); // neg（out[1]）
    m.call("rt_dec_f64");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_FLT as i32);
    m.jmp("bu_done");
    m.label("bu_tn4");
    m.e.mov_r(R::rdi, mem(R::rbp, -112)); // 数字串（out[2]）
    m.e.mov_r(R::rsi, mem(R::rbp, -104)); // 数字数（out[3]）
    m.call("rt_big_from_dec");
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rbp, -120), 0); // neg（out[1]）
    m.jcc(Cc::Eq, "bu_tn5");
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_big_neg");
    m.label("bu_tn5");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_BIG as i32);
    m.jmp("bu_done");
    // ================= S5-1 前置债三件（章 T；与 builtins.rs 九臂逐字同判） =================
    // —— 位与/位或/位异或：i64 域逐位。契约：BIG → 「64 位内的整数」（值无关），
    // 余者 → 「需要整数」；检查序 arg0→arg1 与 VM bit_i64 同序 ——
    m.label("bu_bd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_bd1");
    die_static(m, MSG_BD_ARGC);
    m.label("bu_bd1");
    s5_int_val(m, "bd0", R::rax, R::r14, 0, MSG_BD_BIG, MSG_BD_INT);
    s5_int_val(m, "bd1", R::rdx, R::r14, -16, MSG_BD_BIG, MSG_BD_INT);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::rdx);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_io");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_io1");
    die_static(m, MSG_IO_ARGC);
    m.label("bu_io1");
    s5_int_val(m, "io0", R::rax, R::r14, 0, MSG_IO_BIG, MSG_IO_INT);
    s5_int_val(m, "io1", R::rdx, R::r14, -16, MSG_IO_BIG, MSG_IO_INT);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rdx);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_xo");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_xo1");
    die_static(m, MSG_XO_ARGC);
    m.label("bu_xo1");
    s5_int_val(m, "xo0", R::rax, R::r14, 0, MSG_XO_BIG, MSG_XO_INT);
    s5_int_val(m, "xo1", R::rdx, R::r14, -16, MSG_XO_BIG, MSG_XO_INT);
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rax), R::rdx);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    // —— 位反：!a（两补码全一翻转——xor -1）——
    m.label("bu_nt");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_nt1");
    die_static(m, MSG_NT_ARGC);
    m.label("bu_nt1");
    s5_int_val(m, "nt0", R::rax, R::r14, 0, MSG_NT_BIG, MSG_NT_INT);
    m.e.alu_rm_imm8(AluOp::Xor, OpRm::Reg(R::rax), -1);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    // —— 左移：位数域 0..=63（无符号比——负位数视作超大即越域）；溢出守卫＝
    // 数学值 a·2^b 须落在 i64（a>0 与 MAX>>b 比、a<0 与 MIN>>b 比——Ariane 防线：
    // 不静默丢位）；硬件 shl 掩码 cl&63 的坑已在契约层挡死 ——
    m.label("bu_sl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_sl1");
    die_static(m, MSG_SL_ARGC);
    m.label("bu_sl1");
    s5_int_val(m, "sl0", R::r12, R::r14, 0, MSG_SL_BIG, MSG_SL_INT); // a
    s5_int_val(m, "sl1", R::r13, R::r14, -16, MSG_SL_BIG, MSG_SL_INT); // b（位数）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 63);
    m.jcc(Cc::Be, "bu_sl_rng");
    die_static(m, MSG_SL_BITS);
    m.label("bu_sl_rng");
    m.e.mov_r_imm64(R::rax, i64::MIN as u64);
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r(R::rcx, R::r13);
    m.e.sar_rm_cl(OpRm::Reg(R::rdx)); // MIN >> b
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), 0);
    m.jcc(Cc::Ge, "bu_sl_pos");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r12), R::rdx);
    m.jcc(Cc::Ge, "bu_sl_ok"); // a ≥ MIN>>b → 不溢出
    die_static(m, MSG_SL_OVF);
    m.label("bu_sl_pos");
    m.e.mov_r(R::rdx, R::rax); // rax 仍 = MIN
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1); // MAX
    m.e.sar_rm_cl(OpRm::Reg(R::rdx)); // MAX >> b（rcx 仍 = b）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r12), R::rdx);
    m.jcc(Cc::Le, "bu_sl_ok"); // a ≤ MAX>>b → 不溢出
    die_static(m, MSG_SL_OVF);
    m.label("bu_sl_ok");
    m.e.mov_r(R::rcx, R::r13);
    m.e.mov_r(R::rax, R::r12);
    m.e.shl_rm_cl(OpRm::Reg(R::rax));
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    // —— 右移：算术右移（sar——与 i64>>/BigInt floor 语义一致）；无溢出面 ——
    m.label("bu_sr");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_sr1");
    die_static(m, MSG_SR_ARGC);
    m.label("bu_sr1");
    s5_int_val(m, "sr0", R::r12, R::r14, 0, MSG_SR_BIG, MSG_SR_INT); // a
    s5_int_val(m, "sr1", R::r13, R::r14, -16, MSG_SR_BIG, MSG_SR_INT); // b（位数）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 63);
    m.jcc(Cc::Be, "bu_sr_rng");
    die_static(m, MSG_SR_BITS);
    m.label("bu_sr_rng");
    m.e.mov_r(R::rcx, R::r13);
    m.e.mov_r(R::rax, R::r12);
    m.e.sar_rm_cl(OpRm::Reg(R::rax));
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    // —— 写字节：数组→文件（逐元素 0..255 校验进连续缓冲 → open/write 整写 → close；
    // 短写/出错显式 die——比 写文件 多一重守卫，产 ELF 的正确性前提）——
    // 槽：[rbp-48]=缓冲 [rbp-56]=len [rbp-64]=elems
    m.label("bu_wb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_wb1");
    die_static(m, MSG_WB_ARGC);
    m.label("bu_wb1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_wb2");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_WB_NAME));
    m.e.mov_r_imm32(R::rsi, MSG_WB_NAME.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_WB_NAME)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_wb2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_wb3");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_WB_CONT));
    m.e.mov_r_imm32(R::rsi, MSG_WB_CONT.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_WB_CONT)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_wb3");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // 名 StrObj*
    m.e.mov_r(R::r13, mem(R::r14, -8)); // ArrObj*
                                        // D091：路径内部 NUL 先拒
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_wb_path_ok");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_wb_path_ok");
    m.e.mov_r(R::rcx, mem(R::r13, ARR_LEN));
    m.e.mov_rm_r(mem(R::rbp, -56), R::rcx);
    m.e.mov_r(R::rdx, mem(R::r13, ARR_ELEMS));
    m.e.mov_rm_r(mem(R::rbp, -64), R::rdx);
    m.e.mov_r(R::rdi, R::rcx); // 缓冲＝len 字节
    bump_block(m, "wbb");
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.mov_r_imm32(R::rcx, 0); // i
    m.label("bu_wb_lp");
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, mem(R::rbp, -56));
    m.jcc(Cc::Ae, "bu_wb_dn");
    m.e.mov_r(R::r8, mem(R::rbp, -64));
    m.e.mov_r(R::rax, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::rax); // 元素 Val*
    m.e.mov_r(R::rax, mem(R::r8, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_wb_int");
    // 严查收窄（2026-10-28）：BIG 能收 i64 即受（builtins 写字节 D059 勘误同式；
    // rcx/r8 是 rt_big_to_i64 的 clobber 集——先存槽后恢复）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_wb_big");
    die_static(m, MSG_WB_BYTE);
    m.label("bu_wb_big");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rcx); // i（环计数）
    m.e.mov_rm_r(mem(R::rbp, -80), R::r8); // 元素 Val*
    m.e.mov_r(R::rdi, mem(R::r8, 8));
    m.call("rt_big_to_i64");
    m.e.mov_r(R::rcx, mem(R::rbp, -72));
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "bu_wb_okn");
    die_static(m, MSG_WB_BYTE);
    m.label("bu_wb_okn");
    // 0.x 台账（审计 v2）：不得把收窄后的 i64 写回用户数组元素——
    // 旧实现写 payload 却保留 TAG_BIG，随后打印/比较把 1 当 BigObj* 解引用（野指针）。
    // 值直接送通用 0..255 校验，数组元素保持原样。
    m.e.mov_r(R::rdx, R::r11);
    m.jmp("bu_wb_chk");
    m.label("bu_wb_int");
    m.e.mov_r(R::rdx, mem(R::r8, 8));
    m.label("bu_wb_chk");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rdx), 255); // 无符号比：负数＝超大即越域
    m.jcc(Cc::Be, "bu_wb_ok");
    die_static(m, MSG_WB_BYTE);
    m.label("bu_wb_ok");
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::rcx);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("bu_wb_lp");
    m.label("bu_wb_dn");
    // NUL 终结草稿（写穿修——四 open 点同修，见 bu_wf 注）
    m.e.mov_r(R::rdi, mem(R::r15, 8)); // 名字节长
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new"); // rax＝草稿 bytes（len+1——新地恒零）
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // dst＝草稿
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16)); // src＝名字节
    m.e.mov_r(R::rdx, mem(R::r15, 8)); // 名字节长
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // open 路径＝NUL 终结名
    m.e.mov_r_imm32(R::rsi, 0x241); // O_WRONLY|O_CREAT|O_TRUNC
    m.e.mov_r_imm32(R::rdx, 0x1A4); // 0644
    m.e.mov_r_imm32(R::rax, 2); // open
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_wb_fail");
    m.e.mov_r(R::r12, R::rax); // fd
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_wb_close"); // 空组：造空文件即成
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, mem(R::rbp, -48));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.mov_r_imm32(R::rax, 1); // write
    m.e.syscall();
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::rbp, -56)); // 整写守卫（短写/错 → close＋die）
    m.jcc(Cc::Eq, "bu_wb_close");
    // D098：写失败先 close——fd 已 open，die 可被 接住（曾累积泄漏 fd）
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r_imm32(R::rax, 3); // close
    m.e.syscall();
    m.label("bu_wb_fail");
    die_static(m, MSG_WB_FAIL);
    m.label("bu_wb_close");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r_imm32(R::rax, 3); // close
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_wb_fail"); // D098：close 失败（延迟写 ENOSPC 等）显式报错——与写文件同判
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");
    // —— 读字节：open → fstat 定长 → bump 缓冲 → read 环 → close → 造数组
    // （内联 32B 头——rt_arr_new 的降序拷贝源会走 [基址−16i]，大文件踩穿栈，故不走）——
    // 槽：[rbp-48]=读位 [rbp-56]=elems [rbp-64]=hdr
    m.label("bu_rb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_rb1");
    die_static(m, MSG_RB_ARGC);
    m.label("bu_rb1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rb2");
    m.mov_r_sym(R::rdi, DataSym::Static(MSG_RB_NAME));
    m.e.mov_r_imm32(R::rsi, MSG_RB_NAME.len() as i32);
    m.e.mov_r(R::rdx, R::rax);
    emit_code(m, errcode::classify(MSG_RB_NAME)); // D107：发射器装码（预研 §7.2）
    m.call("rt_die_typ");
    m.label("bu_rb2");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // 名
                                       // D091：路径内部 NUL 先拒
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rb_path_ok");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_rb_path_ok");
    // NUL 终结草稿（写穿修——四 open 点同修，见 bu_wf 注）
    m.e.mov_r(R::rdi, mem(R::r15, 8)); // 名字节长
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new"); // rax＝草稿 bytes（len+1——新地恒零）
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // dst＝草稿
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16)); // src＝名字节
    m.e.mov_r(R::rdx, mem(R::r15, 8)); // 名字节长
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9)); // open 路径＝NUL 终结名
    m.e.mov_r_imm32(R::rsi, 0); // O_RDONLY
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, 2);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rb_fail");
    m.e.mov_r(R::r12, R::rax); // fd
    m.e.mov_r_imm32(R::rdi, 152);
    bump_block(m, "rbs");
    m.e.mov_r(R::r13, R::rax); // stat 缓冲
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r_imm32(R::rax, 5); // fstat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rb_fail");
    // D091：动态读到 EOF（st_size 仅容量提示；虚拟文件/变化文件不再定长）
    m.e.mov_r(R::r14, mem(R::r13, 48)); // st_size
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Gt, "bu_rb_sz");
    m.e.mov_r_imm32(R::r14, 8192);
    m.label("bu_rb_sz");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r14), 8192);
    m.jcc(Cc::Ae, "bu_rb_alloc");
    m.e.mov_r_imm32(R::r14, 8192);
    m.label("bu_rb_alloc");
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // 内容缓冲（名已开完——重用）
    m.e.alu_r_rm(AluOp::Xor, R::r13, OpRm::Reg(R::r13)); // 已读
    m.label("bu_rb_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r13), R::r14);
    m.jcc(Cc::B, "bu_rb_read");
    m.e.alu_r_rm(AluOp::Add, R::r14, OpRm::Reg(R::r14));
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Eq, "bu_rb_fail");
    m.e.mov_r(R::rdi, R::r14);
    m.call("rt_str_new");
    m.e.mov_r(R::r10, R::rax);
    m.e.mov_r(R::rdi, R::r10);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r(R::rdx, R::r13);
    m.call("rt_memcpy");
    m.e.mov_r(R::r15, R::r10);
    m.jmp("bu_rb_lp");
    m.label("bu_rb_read");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r13);
    m.e.mov_r(R::rdx, R::r14);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r13);
    m.e.mov_r_imm32(R::rax, 0); // read
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Gt, "bu_rb_got");
    m.jcc(Cc::Eq, "bu_rb_dn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -4); // EINTR
    m.jcc(Cc::Eq, "bu_rb_read");
    m.jmp("bu_rb_fail");
    m.label("bu_rb_got");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r13), R::rax);
    m.jmp("bu_rb_lp");
    m.label("bu_rb_dn");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r_imm32(R::rax, 3); // close
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rb_fail");
    m.e.mov_r(R::rdi, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4); // 元素块＝len×16B
    bump_block(m, "rbe");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r_imm32(R::rdi, 32);
    bump_block(m, "rbh");
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // ArrObj 头
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx); // rc
    m.e.mov_r(R::rdx, R::r13);
    m.e.mov_rm_r(mem(R::rax, ARR_LEN), R::rdx);
    m.e.mov_rm_r(mem(R::rax, ARR_CAP), R::rdx);
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.mov_rm_r(mem(R::rax, ARR_ELEMS), R::rdx);
    m.e.mov_r_imm32(R::rcx, 0); // i
    m.label("bu_rb_fl");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r13);
    m.jcc(Cc::Ae, "bu_rb_fd");
    m.e.mov_r(R::r8, mem(R::rbp, -56));
    m.e.mov_r(R::rax, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::rax); // 元素槽
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_rm_r(mem(R::r8, 0), R::rax);
    m.e.mov_r(R::r9, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::rcx);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx)); // 清高位（M9b-1 房规）
    m.e.mov_r8_rm8(R::rdx, mem(R::r9, 0));
    m.e.mov_rm_r(mem(R::r8, 8), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("bu_rb_fl");
    m.label("bu_rb_fd");
    m.e.mov_r(R::rdx, mem(R::rbp, -64));
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    m.label("bu_rb_fail");
    die_static(m, MSG_RB_FAIL);
    // —— 字符：码点→单字符（0..=0x10FFFF 且非 UTF-16 代理区；UTF-8 编码 1–4 字节）——
    m.label("bu_ch");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ch1");
    die_static(m, MSG_CH_ARGC);
    m.label("bu_ch1");
    // 码点持被调保存 r12（跨 rt_str_new；M8 r10 教训同族）；BIG 能收 i64 即受
    s5_int_val(m, "ch0", R::r12, R::r14, 0, MSG_CH_BIG, MSG_CH_INT);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), 0);
    m.jcc(Cc::Ge, "bu_ch_a");
    die_static(m, MSG_CH_RANGE);
    m.label("bu_ch_a");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 0x10FFFF);
    m.jcc(Cc::Be, "bu_ch_b");
    die_static(m, MSG_CH_RANGE);
    m.label("bu_ch_b");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 0xD800);
    m.jcc(Cc::B, "bu_ch_v");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 0xDFFF);
    m.jcc(Cc::A, "bu_ch_v");
    die_static(m, MSG_CH_RANGE);
    m.label("bu_ch_v");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 0x80);
    m.jcc(Cc::B, "bu_ch_l1");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 0x800);
    m.jcc(Cc::B, "bu_ch_l2");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 0x10000);
    m.jcc(Cc::B, "bu_ch_l3");
    m.jmp("bu_ch_l4");
    m.label("bu_ch_l1");
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdx, R::r12);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rdx);
    m.jmp("bu_ch_ret");
    m.label("bu_ch_l2");
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdx, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 6);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0xC0);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rdx);
    m.e.mov_r(R::rdx, R::r12);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rdx), 0x3F);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0x80);
    m.e.mov_rm8_r8(mem(R::r9, 1), R::rdx);
    m.jmp("bu_ch_ret");
    m.label("bu_ch_l3");
    m.e.mov_r_imm32(R::rdi, 3);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdx, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 12);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0xE0);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rdx);
    m.e.mov_r(R::rdx, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 6);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rdx), 0x3F);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0x80);
    m.e.mov_rm8_r8(mem(R::r9, 1), R::rdx);
    m.e.mov_r(R::rdx, R::r12);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rdx), 0x3F);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0x80);
    m.e.mov_rm8_r8(mem(R::r9, 2), R::rdx);
    m.jmp("bu_ch_ret");
    m.label("bu_ch_l4");
    m.e.mov_r_imm32(R::rdi, 4);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::rdx, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 18);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0xF0);
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rdx);
    m.e.mov_r(R::rdx, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 12);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rdx), 0x3F);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0x80);
    m.e.mov_rm8_r8(mem(R::r9, 1), R::rdx);
    m.e.mov_r(R::rdx, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 6);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rdx), 0x3F);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0x80);
    m.e.mov_rm8_r8(mem(R::r9, 2), R::rdx);
    m.e.mov_r(R::rdx, R::r12);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rdx), 0x3F);
    m.e.alu_rm_imm32(AluOp::Or, OpRm::Reg(R::rdx), 0x80);
    m.e.mov_rm8_r8(mem(R::r9, 3), R::rdx);
    m.label("bu_ch_ret");
    m.e.mov_r(R::rdx, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // bytes 指针 → StrObj*
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    // —— 连接（D066 接合律）：连接(数组, 分隔符)——一遍量长、一遍拷贝。
    // 与 builtins.rs 逐字同诊断；元素须为文字（与 切分 严格互逆）。
    // 槽：-64 n／-56 元素基址／-72 分隔符字节／-80 分隔符长／-96 缓冲字节／-40 游标／-48 i
    m.label("bu_jn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_jn1");
    die_static(m, MSG_JN_ARGC);
    m.label("bu_jn1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_jn2");
    die_typ_static(m, MSG_JN_A, R::rax);
    m.label("bu_jn2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_jn3");
    die_typ_static(m, MSG_JN_B, R::rax);
    m.label("bu_jn3");
    m.e.mov_r(R::rax, mem(R::r14, 8)); // ArrObj*
    m.e.mov_r(R::rcx, mem(R::rax, 8)); // len
    m.e.mov_rm_r(mem(R::rbp, -64), R::rcx);
    m.e.mov_r(R::rdx, mem(R::rax, 24)); // elems 独立块（D043：增长换块不换头）
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdx);
    m.e.mov_r(R::rax, mem(R::r14, -8)); // sep StrObj*
    m.e.mov_r(R::rcx, mem(R::rax, 8));
    m.e.mov_rm_r(mem(R::rbp, -80), R::rcx);
    m.e.lea_r_m(R::rdx, Mem::disp(R::rax, 16));
    m.e.mov_rm_r(mem(R::rbp, -72), R::rdx);
    // ① 量长：total = Σlen + sep×(n−1)，顺带验元素类型（无调用，r8/r9 安全）
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9));
    m.label("bu_jn_s1");
    m.e.mov_r(R::r10, mem(R::rbp, -64));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::r10);
    m.jcc(Cc::Ae, "bu_jn_s9");
    m.e.mov_r(R::r11, R::r9);
    m.e.shl_rm_imm8(OpRm::Reg(R::r11), 4);
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.mov_r(R::rax, mem(R::r11, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_jn_s2");
    die_typ_static(m, MSG_JN_E, R::rax);
    m.label("bu_jn_s2");
    m.e.mov_r(R::rax, mem(R::r11, 8));
    m.e.mov_r(R::rax, mem(R::rax, 8));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::rax);
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "bu_jn_s3");
    m.e.mov_r(R::r10, mem(R::rbp, -80));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r10);
    m.label("bu_jn_s3");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.jmp("bu_jn_s1");
    m.label("bu_jn_s9");
    // ② 一次分配（bump 无回收——量长后只分配一次是关键）
    m.e.mov_r(R::rdi, R::r8);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax); // bytes
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // 游标
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9));
    m.e.mov_rm_r(mem(R::rbp, -48), R::r9);
    // ③ 拷贝（每次调用后一律从槽重载——rt_memcpy 的存活寄存器不作假设）
    m.label("bu_jn_c1");
    m.e.mov_r(R::r10, mem(R::rbp, -64));
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::r10);
    m.jcc(Cc::Ae, "bu_jn_c9");
    m.e.mov_r(R::r11, R::r9);
    m.e.shl_rm_imm8(OpRm::Reg(R::r11), 4);
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r10);
    m.e.mov_r(R::rax, mem(R::r11, 8)); // StrObj*
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "bu_jn_c2");
    m.e.mov_r(R::rdi, mem(R::rbp, -40));
    m.e.mov_r(R::rsi, mem(R::rbp, -72));
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.mov_r(R::r10, mem(R::rbp, -80));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.label("bu_jn_c2");
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::rdx, mem(R::rax, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rax, 16));
    m.e.mov_r(R::rdi, mem(R::rbp, -40));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.mov_r(R::r10, mem(R::rbp, -104));
    m.e.mov_r(R::r10, mem(R::r10, 8));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -48), 1);
    m.jmp("bu_jn_c1");
    m.label("bu_jn_c9");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.mov_r(R::rcx, mem(R::rbp, -96));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_rm_r(mem(R::rcx, -8), R::rax); // StrObj.len
    m.e.mov_r(R::rdx, R::rcx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // bytes → StrObj*
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");

    // —— 警告（D068）：警告(消息, 行号) → stderr「警告：<消息>（第 N 行）」+换行；不终止，返回 空 ——
    // 槽：-40 消息 StrObj*／-48 行号值；数字走 rt_int_to_buf（栈上 32B 草稿）
    m.label("bu_wn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_wn1");
    die_static(m, MSG_WN_ARGC);
    m.label("bu_wn1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_wn2");
    die_typ_static(m, MSG_WN_A, R::rax);
    m.label("bu_wn2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_wn3");
    die_typ_static(m, MSG_WN_B, R::rax);
    m.label("bu_wn3");
    m.e.mov_r(R::rax, mem(R::r14, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.mov_r(R::rax, mem(R::r14, -8));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    // 「警告：」
    m.mov_r_sym(R::rsi, DataSym::Static(W_PRE));
    m.e.mov_r_imm32(R::rdx, W_PRE.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    // 消息体
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.mov_r(R::rdx, mem(R::rax, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rax, 16));
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    // 「（第 」
    m.mov_r_sym(R::rsi, DataSym::Static(S_LINE_PRE));
    m.e.mov_r_imm32(R::rdx, S_LINE_PRE.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    // 十进制行号
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32));
    m.call("rt_int_to_buf");
    m.e.lea_r_m(R::rsi, Mem::disp(R::rsp, 32));
    m.e.alu_r_rm(AluOp::Sub, R::rsi, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    // 「 行）」+ 换行
    m.mov_r_sym(R::rsi, DataSym::Static(S_LINE_SUF));
    m.e.mov_r_imm32(R::rdx, S_LINE_SUF.len() as i32);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.mov_r_sym(R::rsi, DataSym::Nl);
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.jmp("bu_done");

    // —— D175 文件系统面一（48–51）：路径单参/双参 → syscall 直连 ——
    // 共用尾序：argc/type 闸 → rt_nul_free NUL 先拒 → rt_str_new(len+1)
    // NUL 终结草稿（新地恒零）＋rt_memcpy 名字节 → syscall → rax 符号位
    // 判失败 → die FAIL 文案；成功落 TAG_NULL。Python os 显式分离设计
    // （unlink/rmdir/mkdir/rename 薄包装），裁 C remove() 静默多态。
    m.label("bu_un");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_un1");
    die_static(m, MSG_DELF_ARGC);
    m.label("bu_un1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_un2");
    die_typ_static(m, MSG_DELF_TYPE, R::rax);
    m.label("bu_un2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_un3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_un3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rax, 87); // unlink
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_un_fail");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.jmp("bu_done");
    m.label("bu_un_fail");
    die_static(m, MSG_DELF_FAIL);

    m.label("bu_mkd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_mkd1");
    die_static(m, MSG_MKD_ARGC);
    m.label("bu_mkd1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_mkd2");
    die_typ_static(m, MSG_MKD_TYPE, R::rax);
    m.label("bu_mkd2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_mkd3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_mkd3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rsi, 0x1ED); // 0755
    m.e.mov_r_imm32(R::rax, 83); // mkdir
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_mkd_fail");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.jmp("bu_done");
    m.label("bu_mkd_fail");
    die_static(m, MSG_MKD_FAIL);

    m.label("bu_rmd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_rmd1");
    die_static(m, MSG_RMD_ARGC);
    m.label("bu_rmd1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rmd2");
    die_typ_static(m, MSG_RMD_TYPE, R::rax);
    m.label("bu_rmd2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rmd3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_rmd3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rax, 84); // rmdir
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rmd_fail");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.jmp("bu_done");
    m.label("bu_rmd_fail");
    die_static(m, MSG_RMD_FAIL);

    m.label("bu_ren");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_ren1");
    die_static(m, MSG_REN_ARGC);
    m.label("bu_ren1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ren2");
    die_typ_static(m, MSG_REN_A, R::rax);
    m.label("bu_ren2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ren3");
    die_typ_static(m, MSG_REN_B, R::rax);
    m.label("bu_ren3");
    // 旧路径 NUL 检查＋终结草稿 → [rbp-40]；新路径同 → [rbp-48]
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_ren4");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_ren4");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_rm_r(mem(R::rbp, -40), R::r9);
    m.e.mov_r(R::r15, mem(R::r14, -8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_ren5");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_ren5");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_rm_r(mem(R::rbp, -48), R::r9);
    m.e.mov_r(R::rdi, mem(R::rbp, -40));
    m.e.mov_r(R::rsi, mem(R::rbp, -48));
    m.e.mov_r_imm32(R::rax, 82); // rename
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_ren_fail");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.jmp("bu_done");
    m.label("bu_ren_fail");
    die_static(m, MSG_REN_FAIL);

    // —— D177 文件系统面二（52–53）——
    // 列目录：open(O_DIRECTORY) → 循环 getdents64(217) → dirent64 走链
    // （d_reclen u16 在 +16，d_name 在 +19）→ 跳 ./.. → rt_utf8_ok 严验
    // （D090——非法名显式 die）→ 造 StrObj（家规：obj = bytes−16）→ 入数组 →
    // 二分插入排序（码点序＝UTF-8 字节序——rt_strcmp 无符号字节同序）→ 返数组。
    // 帧槽：-56 fd／-64 批缓冲／-72 草稿(walk 期改存 obj)／-80 ArrObj／
    // -88 pos(sort 期改存 lo)／-96 Val.val(sort 期改存 hi)／-104 Val.tag
    // (sort 期改存 tmp.val)／-112 reclen(sort 期改存 tmp.tag)／-120 end／-128 hi。
    m.label("bu_ld");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ld1");
    die_static(m, MSG_LD_ARGC);
    m.label("bu_ld1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ld2");
    die_typ_static(m, MSG_LD_TYPE, R::rax);
    m.label("bu_ld2");
    // 路径草稿（D175 同款）：NUL 先拒 → rt_str_new(len+1) 终结草稿 → memcpy
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_ld3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_ld3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_rm_r(mem(R::rbp, -72), R::r9);
    // open(路径, O_RDONLY|O_DIRECTORY = 0x10000, 0)——非目录 ENOTDIR 一并 die FAIL
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rsi, 0x10000);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r_imm32(R::rax, 2); // open
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_ld_fail");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    // 4KB 批缓冲（bump 草稿——单条 dirent ≤ 19+255+pad < 4096）
    m.e.mov_r_imm32(R::rdi, 4096);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    // 结果数组（count=0 跳过元素拷贝；push 期 len==cap 自扩）
    m.e.alu_r_rm(AluOp::Xor, R::rdi, OpRm::Reg(R::rdi));
    m.e.alu_r_rm(AluOp::Xor, R::rsi, OpRm::Reg(R::rsi));
    m.call("rt_arr_new");
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax);
    // —— 装填：getdents64 至返 0 ——
    m.label("bu_ld_fill");
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r(R::rsi, mem(R::rbp, -64));
    m.e.mov_r_imm32(R::rdx, 4096);
    m.e.mov_r_imm32(R::rax, 217); // getdents64
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_ld_fail");
    m.jcc(Cc::Eq, "bu_ld_close");
    // pos = buf；end = buf + n
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax);
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.mov_rm_r(mem(R::rbp, -88), R::rcx);
    m.e.mov_r(R::r8, mem(R::rbp, -120));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::rcx);
    m.e.mov_rm_r(mem(R::rbp, -120), R::r8);
    m.label("bu_ld_walk");
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r8, mem(R::rbp, -120));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rcx);
    m.jcc(Cc::Be, "bu_ld_fill"); // pos >= end → 本批走完，续装填
    // reclen = word [pos+16]（qword 载入掩 0xFFFF；0＝坏目录防御 die）
    m.e.mov_r(R::r9, mem(R::rcx, 16));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::r9), 0xFFFF);
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Ne, "bu_ld4");
    die_static(m, MSG_LD_FAIL);
    m.label("bu_ld4");
    m.e.mov_rm_r(mem(R::rbp, -112), R::r9); // reclen 暂存（walk 期；sort 期改存 tmp.tag）
    // name = pos+19；内联扫 NUL 定长（上限 256——内核保证 reclen 内有 NUL）
    m.e.lea_r_m(R::r10, Mem::disp(R::rcx, 19));
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11));
    m.label("bu_ld_sl");
    m.e.mov_r(R::rcx, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r11);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_ld_sld");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r11), 256);
    m.jcc(Cc::B, "bu_ld_sl");
    die_static(m, MSG_LD_FAIL);
    m.label("bu_ld_sld");
    // 跳 "." / ".."（内核会返回——库层滤）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r11), 1);
    m.jcc(Cc::Ne, "bu_ld_d1");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r10, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x2E);
    m.jcc(Cc::Eq, "bu_ld_skip");
    m.jmp("bu_ld_d2");
    m.label("bu_ld_d1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r11), 2);
    m.jcc(Cc::Ne, "bu_ld_d2");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r10, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x2E);
    m.jcc(Cc::Ne, "bu_ld_d2");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r10, 1));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0x2E);
    m.jcc(Cc::Eq, "bu_ld_skip");
    m.label("bu_ld_d2");
    // StrObj：名字指针先落 -96（rt_str_new 践踏 r10——emu 围栏实锤）、bytes 落
    // -104（rt_memcpy 践踏 rax）→ obj = bytes−16（D128 家规）→ 存 -96
    m.e.mov_rm_r(mem(R::rbp, -96), R::r10);
    m.e.mov_r(R::rdi, OpRm::Reg(R::r11));
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.mov_r(R::rsi, mem(R::rbp, -96));
    m.e.mov_r(R::rdx, OpRm::Reg(R::r11));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rax), 16);
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax);
    // 严格 UTF-8（D090 同判——非法名显式 die 不静默 lossy）
    m.e.mov_r(R::rdi, mem(R::rbp, -96));
    m.e.lea_r_m(R::rdi, Mem::disp(R::rdi, 16));
    m.e.mov_r(R::rsi, OpRm::Reg(R::r11));
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_ld_fail");
    // Val{TAG_STR, obj} → rt_arr_push（obj 已在 -96＝Val.val 槽）
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -104));
    m.call("rt_arr_push");
    // pos += reclen（reclen 已在 -112）
    m.label("bu_ld_skip");
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r9, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_rm_r(mem(R::rbp, -88), R::rcx);
    m.jmp("bu_ld_walk");
    m.label("bu_ld_close");
    // close(fd)（忽略返回）
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r_imm32(R::rax, 3); // close
    m.e.syscall();
    // —— 排序：二分插入（稳定无关——名字唯一；比较＝rt_strcmp 无符号字节）——
    m.e.mov_r(R::rbx, mem(R::rbp, -80));
    m.e.mov_r(R::r13, mem(R::rbx, ARR_LEN));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::B, "bu_ld_out");
    m.e.mov_r(R::r14, mem(R::rbx, ARR_ELEMS));
    m.e.mov_r_imm32(R::r12, 1); // i = 1
    m.label("bu_ld_si");
    m.e.alu_rm_r(AluOp::Cmp, R::r12, R::r13);
    m.jcc(Cc::Ae, "bu_ld_out");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // lo = 0
    m.e.mov_rm_r(mem(R::rbp, -96), R::r12); // hi = i
    m.label("bu_ld_bs");
    m.e.mov_r(R::rax, mem(R::rbp, -88));
    m.e.mov_r(R::r8, mem(R::rbp, -96));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::rax);
    m.jcc(Cc::Be, "bu_ld_rot"); // lo >= hi → 插入点定
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::rax); // hi + lo
    m.e.shr_rm_imm8(OpRm::Reg(R::r8), 1);
    m.e.mov_r(R::rbx, R::r8); // mid
    // rdi = elem[mid].val（StrObj*）
    m.e.mov_r(R::rax, R::rbx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::rcx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_r(R::rdi, mem(R::rcx, 8));
    // rsi = elem[i].val
    m.e.mov_r(R::rax, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::rcx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_r(R::rsi, mem(R::rcx, 8));
    m.call("rt_strcmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Gt, "bu_ld_bshi");
    m.e.mov_r(R::rax, mem(R::rbp, -88));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // lo = mid + 1
    m.jmp("bu_ld_bs");
    m.label("bu_ld_bshi");
    m.e.mov_r(R::rax, R::rbx);
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax); // hi = mid
    m.jmp("bu_ld_bs");
    m.label("bu_ld_rot");
    // tmp = elem[i]（-112 tag／-104 val）
    m.e.mov_r(R::rax, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::rcx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_r(R::rax, mem(R::rcx, 0));
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.e.mov_r(R::rax, mem(R::rcx, 8));
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.mov_r(R::r15, R::r12); // j = i
    m.label("bu_ld_rl");
    m.e.mov_r(R::r8, mem(R::rbp, -88)); // lo
    m.e.alu_rm_r(AluOp::Cmp, R::r15, R::r8);
    m.jcc(Cc::Eq, "bu_ld_rd");
    // elem[j] = elem[j-1]
    m.e.mov_r(R::rax, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::rcx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_r(R::r9, R::r15);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.e.mov_r(R::rax, R::r9);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r8, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::rax);
    m.e.mov_r(R::rax, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    m.e.mov_r(R::rax, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r15), 1);
    m.jmp("bu_ld_rl");
    m.label("bu_ld_rd");
    // elem[lo] = tmp（此刻 j == lo）
    m.e.mov_r(R::rax, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::rcx, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_rm_r(mem(R::rcx, 8), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1);
    m.jmp("bu_ld_si");
    m.label("bu_ld_out");
    m.e.mov_r(R::rax, mem(R::rbp, -80));
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");
    m.label("bu_ld_fail");
    die_static(m, MSG_LD_FAIL);

    // 判在：faccessat(AT_FDCWD=-100, 路径, F_OK=0, flags=0)——跟随链；
    // 返 0 → 真，其余（ENOENT/断链/权限）→ 假（os.path.exists 同判——谓词不 die）。
    // NUL 照 die（D091——内核在 NUL 处截断，静默错判正是要显式拒绝的形态）。
    m.label("bu_ex");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ex1");
    die_static(m, MSG_EX_ARGC);
    m.label("bu_ex1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ex2");
    die_typ_static(m, MSG_EX_TYPE, R::rax);
    m.label("bu_ex2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_ex3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_ex3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx)); // F_OK
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags = 0（跟随链）
    m.e.mov_r_imm32(R::rax, 269); // faccessat（x86-64：257=openat——曾误记 257，
    // 真机配方探针判在恒假当场拦截：openat 打开文件返 fd>0 恒判假）
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jcc(Cc::Ne, "bu_ex4"); // 非 0（不在）→ 保 假
    m.e.mov_r_imm32(R::rdx, 1); // 0（在）→ 真
    m.label("bu_ex4");
    m.jmp("bu_done");

    // —— D178 文件系统面三（54–55）——
    // 是目录/是文件：newfstatat(262, AT_FDCWD, 路径, statbuf, flags=0)——跟随链
    // （stat 语义）；st_mode@24 与 S_IFMT(0xF000) 掩码后判 S_IFDIR(0x4000)／
    // S_IFREG(0x8000)。谓词不 die 失败面——stat 任何错误（ENOENT/断链/权限）
    // → 假（os.path.isdir/isfile、Path::is_dir/is_file 同判）；FIFO/套接字/
    // 设备两问皆假（S_IFMT 不匹配即假）。NUL 照 die（D091）。
    // 帧槽：-56 statbuf（144 B bump 草稿）。
    m.label("bu_idir");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_idir1");
    die_static(m, MSG_SD_ARGC);
    m.label("bu_idir1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_idir2");
    die_typ_static(m, MSG_SD_TYPE, R::rax);
    m.label("bu_idir2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_idir3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_idir3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, 144);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags=0（跟随链）
    m.e.mov_r_imm32(R::rax, 262); // newfstatat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jcc(Cc::Ne, "bu_idir_no"); // stat 失败 → 假
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_r(R::rax, mem(R::rax, 24)); // st_mode（qword 载入——高 32 位 uid 后掩）
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), 0xF000); // S_IFMT
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x4000); // S_IFDIR
    m.jcc(Cc::Ne, "bu_idir_no");
    m.e.mov_r_imm32(R::rdx, 1);
    m.label("bu_idir_no");
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32); // 两支路 rax 曾装 mode（S_IF 不匹配支同样）——标签后无条件恢复 tag
    m.jmp("bu_done");

    m.label("bu_ifil");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ifil1");
    die_static(m, MSG_SF_ARGC);
    m.label("bu_ifil1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ifil2");
    die_typ_static(m, MSG_SF_TYPE, R::rax);
    m.label("bu_ifil2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_ifil3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_ifil3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, 144);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags=0（跟随链）
    m.e.mov_r_imm32(R::rax, 262); // newfstatat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jcc(Cc::Ne, "bu_ifil_no"); // stat 失败 → 假
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_r(R::rax, mem(R::rax, 24)); // st_mode（qword 载入——高 32 位 uid 后掩）
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), 0xF000); // S_IFMT
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x8000); // S_IFREG
    m.jcc(Cc::Ne, "bu_ifil_no");
    m.e.mov_r_imm32(R::rdx, 1);
    m.label("bu_ifil_no");
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32); // 同上
    m.jmp("bu_done");

    // —— D179 程序环境面（56–58，读面三件；写面 setenv/chdir 记账 1.x）——
    // 当前目录：getcwd(79)（内核表复核 2026-11-11：unistd_64.h #79——房规）。
    // 缓冲自扫 NUL 定长（不依赖内核返回值含否 NUL——man 页未明言，防御式；
    // 真机探针双验）；失败 die「当前目录失败」（Python OSError/Go error/Rust Err
    // 同族——无语言在 cwd 失效时静默）；非 UTF-8 die 非 UTF8（D090 法域）。
    // 槽：-48 草稿 StrObj*（8192B——内核 cwd 上限 min(PATH_MAX,页大小) 页）。
    m.label("bu_gcwd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 0);
    m.jcc(Cc::Eq, "bu_gcwd1");
    die_static(m, MSG_GC_ARGC);
    m.label("bu_gcwd1");
    m.e.mov_r_imm32(R::rdi, 8192);
    m.call("rt_str_new"); // 草稿（返 bytes 指针——obj＝bytes−16；仅作缓冲头）
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.mov_r(R::rdi, R::rax); // buf＝bytes
    m.e.mov_r_imm32(R::rsi, 8192); // size
    m.e.mov_r_imm32(R::rax, 79); // getcwd
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_gcwd_f"); // 负 errno → 失败
    // 自扫 NUL 定长（r10=游标 r11=计数——字节读先清零再装，M4-18 同律；
    // 计数过 utf8/str_new 两调用→ 收尾转存 r14——r10/r11 双双被踩）
    m.e.mov_r(R::r10, mem(R::rbp, -48));
    m.e.mov_r_imm32(R::r11, 0);
    m.label("bu_gcwd2");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::r10, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_gcwd3");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("bu_gcwd2");
    m.label("bu_gcwd3");
    // r11 = 路径字节数（不含 NUL）→ 严格 UTF-8 校验 → 结果 StrObj
    m.e.mov_r(R::r8, R::r11); // len→r8（被调保存；r14 是 args 基址——契约不可覆）
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.e.mov_r(R::rsi, R::r8);
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_gcwd_u");
    m.e.mov_r(R::rdi, R::r8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, OpRm::Reg(R::rax)); // 结果 bytes
    m.e.mov_rm_r(mem(R::r15, -8), R::r8); // len 域（obj+8＝bytes−8）
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, mem(R::rbp, -48));
    m.e.mov_r(R::rdx, R::r8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1); // 含 NUL
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, R::r15);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // pay＝obj＝bytes−16
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_gcwd_f");
    die_static(m, MSG_GC_FAIL);
    m.label("bu_gcwd_u");
    die_static(m, MSG_GC_UTF8);

    // 环境变量(名, 缺省?)：rt_env_find 查 _start 捕获的 envp 链；缺名＋无缺省
    // → rt_die_envmiss（码=键缺失——与字典缺键 W01 同构，文案按站点）；缺名＋
    // 有缺省 → 缺省原值（D101——Python os.getenv(k, default) 精华）；在场空值
    // → ""（与缺名严格可分——Go LookupEnv 区分原则）；值非 UTF-8 die 非 UTF8。
    m.label("bu_env");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_env1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_env1");
    die_static(m, MSG_EV_ARGC);
    m.label("bu_env1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_env2");
    die_typ_static(m, MSG_EV_TYPE, R::rax);
    m.label("bu_env2");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // 名 StrObj*
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_env_find"); // rax=值 bytes* rdx=值长；0/0=缺名
    m.e.mov_r(R::r9, R::rax); // 值 ptr
    m.e.mov_r(R::r8, R::rdx); // 值长→r8（被调保存；r14 是 args 基址——契约不可覆）
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "bu_env_m");
    m.e.mov_r(R::rdi, R::r9);
    m.e.mov_r(R::rsi, R::r8);
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_env_u");
    m.e.mov_r(R::rdi, R::r8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, OpRm::Reg(R::rax)); // 值 bytes
    m.e.mov_rm_r(mem(R::r15, -8), R::r8); // len 域（obj+8＝bytes−8）
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, R::r9);
    m.e.mov_r(R::rdx, R::r8);
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, R::r15);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16); // pay＝obj＝bytes−16
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_env_m");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Ne, "bu_env_d"); // 无缺省 → die
    m.e.mov_r(R::rax, mem(R::r14, -16)); // args[1] tag（实参槽降址 −16i——M4-7；缺省原值不限类型）
    m.e.mov_r(R::rdx, mem(R::r14, -8));
    m.jmp("bu_done");
    m.label("bu_env_d");
    m.e.mov_r(R::rdi, mem(R::r14, 8)); // 名 StrObj*
    m.call("rt_die_envmiss");
    m.label("bu_env_u");
    die_static(m, MSG_EV_UTF8);

    // 环境列：快照典（名→值，插入序=环境序——Go Environ「a copy」/Rust vars
    // 快照同族；Java 不可变 map 同）。两遍：计数＋整项 UTF-8 校验（ASCII '='
    // 自同步——整项合法即键值两段皆合法）→ bump 32n 草稿 → 第二遍造键/值
    // StrObj 降址填对（rt_dict_new 契约：pair i 键 Val 在 src−32i、值 Val 在键下
    // 16B——M4-7）→ rt_dict_new。
    // 槽：-40 对数 n；-48 src（pair0 键槽）；-56 项头；-64 键长；-72 值头；-80 值长。
    m.label("bu_envl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 0);
    m.jcc(Cc::Eq, "bu_envl1");
    die_static(m, MSG_EL_ARGC);
    m.label("bu_envl1");
    // 第一遍：计数＋整项 UTF-8 校验（两步装——r11＝槽址 → r15＝链基值；
    // 计数器用 r8——r10 是 rt_utf8_ok 的内部游标，跨调用即被改成项长）
    m.mov_r_sym(R::r11, DataSym::Envp);
    m.e.mov_r(R::r15, mem(R::r11, 0));
    m.e.mov_r_imm32(R::r8, 0);
    m.label("bu_envl_c");
    m.e.mov_r(R::rcx, mem(R::r15, 0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 8);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_envl_n");
    m.e.mov_r(R::rdi, R::rcx); // 项头
    m.e.mov_r(R::rsi, R::rcx); // 游标
    m.label("bu_envl_l");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rsi, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_envl_v");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.jmp("bu_envl_l");
    m.label("bu_envl_v");
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::rcx); // 项长
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_envl_u");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bu_envl_c");
    m.label("bu_envl_u");
    die_static(m, MSG_EV_UTF8);
    m.label("bu_envl_n");
    m.e.mov_rm_r(mem(R::rbp, -40), R::r8); // n
    // r8 是计数器（r10 是 rt_utf8_ok 的私有游标，跨调用已被改成项长——D179 排障⑤
    // 只搬了计数器、漏搬消费者：块按 32·r10 分配而循环按 n 写，下溢 32B 砸 Envp 槽）
    m.e.mov_r(R::r11, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::r11), 5); // 32n
    m.e.mov_r(R::rdi, R::r11);
    bump_block(m, "el"); // rax = 草稿块 P
    m.e.mov_r(R::r14, R::rax);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r14), R::r11);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r14), 16); // pair0 键槽＝P+32n−16（末对值槽落 P+0/P+8——rt_dict_new 契约；D179 排障⑥）
    m.e.mov_rm_r(mem(R::rbp, -48), R::r14); // src
    // 第二遍：重走链，逐项造键/值 StrObj 降址填对（两步装——r9＝槽址）
    m.mov_r_sym(R::r9, DataSym::Envp);
    m.e.mov_r(R::r15, mem(R::r9, 0));
    m.label("bu_envl_b");
    m.e.mov_r(R::rcx, mem(R::r15, 0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 8);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_envl_f");
    m.e.mov_r(R::rsi, R::rcx); // 游标
    m.label("bu_envl_l2");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rsi, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_envl_v2");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.jmp("bu_envl_l2");
    m.label("bu_envl_v2");
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::rcx); // 项长
    // 找 '='（键长＝'=' 位 − 项头）
    m.e.mov_r(R::rdi, R::rcx);
    m.label("bu_envl_k");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61); // '='
    m.jcc(Cc::Eq, "bu_envl_k2");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.jmp("bu_envl_k");
    m.label("bu_envl_k2");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rcx); // 项头
    m.e.mov_r(R::r10, R::rdi);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rcx); // 键长
    m.e.mov_rm_r(mem(R::rbp, -64), R::r10);
    m.e.mov_r(R::rdx, R::rsi); // 项长
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r10);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1); // 值长
    m.e.mov_rm_r(mem(R::rbp, -80), R::rdx);
    m.e.lea_r_m(R::rcx, Mem::disp(R::rdi, 1)); // 值头
    m.e.mov_rm_r(mem(R::rbp, -72), R::rcx);
    // 造键 StrObj → 写键 Val [r14]（pay＝obj＝bytes−16）
    m.e.mov_r(R::rdi, mem(R::rbp, -64));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r11, OpRm::Reg(R::rax)); // 键 bytes
    m.e.mov_r(R::rdx, mem(R::rbp, -64));
    m.e.mov_rm_r(mem(R::r11, -8), R::rdx); // len 域
    m.e.mov_r(R::rdi, R::r11);
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r14, 0), R::rax);
    m.e.mov_r(R::rdx, R::r11);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_rm_r(mem(R::r14, 8), R::rdx);
    // 造值 StrObj → 写值 Val [r14−16]（键槽下方 16B——rt_dict_new 契约）
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r11, OpRm::Reg(R::rax)); // 值 bytes
    m.e.mov_r(R::rdx, mem(R::rbp, -80));
    m.e.mov_rm_r(mem(R::r11, -8), R::rdx); // len 域
    m.e.mov_r(R::rdi, R::r11);
    m.e.mov_r(R::rsi, mem(R::rbp, -72));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::r14, -16), R::rax);
    m.e.mov_r(R::rdx, R::r11);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_rm_r(mem(R::r14, -8), R::rdx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r14), 32);
    m.jmp("bu_envl_b");
    m.label("bu_envl_f");
    m.e.mov_r(R::rdi, mem(R::rbp, -40)); // n
    m.e.mov_r(R::rsi, mem(R::rbp, -48)); // src
    m.call("rt_dict_new");
    m.e.mov_r(R::rdx, OpRm::Reg(R::rax));
    m.e.mov_r_imm32(R::rax, TAG_DICT as i32);
    m.jmp("bu_done");

    // —— D200 环境写面（68/69）——
    // 设环境变量(名, 值)：名先验（非空/无 =/无 NUL），值验 NUL；空文字＝在场空值
    // （不删除）。条目串「名=值\0」落 bump 堆；链上同名覆盖（保位置），否则复制
    // 链到新数组（n+2 指针）追加并更新 Envp 槽——环境变量/环境列/运行 同源可见。
    // 槽：-40 名 obj；-48 值 obj；-56 新条目；-64 旧链项数 n。
    m.label("bu_se");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_se1");
    die_static(m, MSG_SE_ARGC);
    m.label("bu_se1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_se2");
    die_typ_static(m, MSG_SE_NTYPE, R::rax);
    m.label("bu_se2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_se3");
    die_typ_static(m, MSG_SE_VTYPE, R::rax);
    m.label("bu_se3");
    m.e.mov_r(R::r15, mem(R::r14, 8)); // 名 obj
    m.e.mov_rm_r(mem(R::rbp, -40), R::r15);
    m.e.mov_r(R::r9, mem(R::r14, -8)); // 值 obj
    m.e.mov_rm_r(mem(R::rbp, -48), R::r9);
    // 名非空
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "bu_se4");
    die_static(m, MSG_ENV_EMPTY);
    m.label("bu_se4");
    // 名无 NUL
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_se5");
    die_static(m, MSG_ENV_NUL);
    m.label("bu_se5");
    // 名无 '='
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.label("bu_se6");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_se7");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_se_eq");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("bu_se6");
    m.label("bu_se_eq");
    die_static(m, MSG_ENV_EQ);
    m.label("bu_se7");
    // 值无 NUL
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r9, 16));
    m.e.mov_r(R::rsi, mem(R::r9, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_se8");
    die_static(m, MSG_ENV_NUL);
    m.label("bu_se8");
    // 条目串：名 + '=' + 值 + NUL
    m.e.mov_r(R::r15, mem(R::rbp, -40));
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::r9, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r11, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -56), R::r11);
    // 拷名
    m.e.mov_r(R::rdi, R::r11);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    // '=' 落 名长处
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r15, 8));
    m.e.mov_r_imm32(R::rax, 61);
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    // 拷值（'=' 后一字节）
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r9, 16));
    m.e.mov_r(R::rdx, mem(R::r9, 8));
    m.call("rt_memcpy");
    // NUL 落 值长处
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r9, 8));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    // 链上找同名槽
    m.e.mov_r(R::r15, mem(R::rbp, -40));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_env_slot");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_se_append");
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.mov_rm_r(mem(R::rax, 0), R::rdx);
    m.jmp("bu_se_done");
    m.label("bu_se_append");
    // 数旧链项数 n
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::r15, mem(R::r10, 0));
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("bu_se_cnt");
    m.e.mov_r(R::rcx, mem(R::r15, 0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 8);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_se_cnt_done");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bu_se_cnt");
    m.label("bu_se_cnt_done");
    m.e.mov_rm_r(mem(R::rbp, -64), R::r8);
    // 新数组 (n+2)*8
    m.e.mov_r(R::rdi, R::r8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 3);
    bump_block(m, "se");
    m.e.mov_r(R::r15, OpRm::Reg(R::rax));
    // 拷旧 n 指针
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::rsi, mem(R::r10, 0));
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rdx, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.call("rt_memcpy");
    // 新条目落 n*8，NULL 落 +8
    m.e.mov_r(R::rdx, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.e.alu_r_rm(AluOp::Add, R::rdx, OpRm::Reg(R::r15));
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.mov_rm_r(mem(R::rdx, 0), R::rcx);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rdx, 8), R::rax);
    // 更新 Envp 槽
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_rm_r(mem(R::r10, 0), R::r15);
    m.label("bu_se_done");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");

    // 删环境变量(名)：名先验同 设；链上摘除**全部同名项**（D282——每轮摘首个后
    // 重新查找，直到无同名；后续指针左移，NULL 前移）；缺失幂等。
    m.label("bu_ue");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ue1");
    die_static(m, MSG_UE_ARGC);
    m.label("bu_ue1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ue2");
    die_typ_static(m, MSG_UE_NTYPE, R::rax);
    m.label("bu_ue2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::r15);
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "bu_ue3");
    die_static(m, MSG_ENV_EMPTY);
    m.label("bu_ue3");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_ue4");
    die_static(m, MSG_ENV_NUL);
    m.label("bu_ue4");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.label("bu_ue5");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_ue6");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_ue_eq");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("bu_ue5");
    m.label("bu_ue_eq");
    die_static(m, MSG_ENV_EQ);
    m.label("bu_ue6");
    m.e.mov_r(R::r15, mem(R::rbp, -40));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_env_slot");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_ue_done");
    m.e.mov_r(R::rdx, OpRm::Reg(R::rax)); // 槽
    m.e.mov_r(R::rcx, OpRm::Reg(R::rax));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 8);
    m.label("bu_ue_shift");
    m.e.mov_r(R::r8, mem(R::rcx, 0));
    m.e.mov_rm_r(mem(R::rdx, 0), R::r8);
    m.e.test_rm_r(OpRm::Reg(R::r8), R::r8);
    // D282：摘除一项后回到 bu_ue6 重新查找——同名重复项必须全删；
    // 否则「摘下首个会翻出后者」（Go syscall/env_unix.go 注释点名的安全面）。
    m.jcc(Cc::Eq, "bu_ue6");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 8);
    m.jmp("bu_ue_shift");
    m.label("bu_ue_done");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");

    // —— D180 文件系统面四（59–61，符号链接与度量）——
    // 是链接：lstat 视角（newfstatat flags=AT_SYMLINK_NOFOLLOW=0x100）判 S_IFLNK；
    // 谓词不 die 失败面（任何错误→假）；断链仍真——与 判在（跟随、断链假）互补。
    // 槽：-56 statbuf。
    m.label("bu_islnk");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_islnk1");
    die_static(m, MSG_IL_ARGC);
    m.label("bu_islnk1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_islnk2");
    die_typ_static(m, MSG_IL_TYPE, R::rax);
    m.label("bu_islnk2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_islnk3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_islnk3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, 144);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.mov_r_imm32(R::r10, 0x100); // AT_SYMLINK_NOFOLLOW（不跟随）
    m.e.mov_r_imm32(R::rax, 262); // newfstatat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jcc(Cc::Ne, "bu_islnk_no"); // stat 失败 → 假
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_r(R::rax, mem(R::rax, 24)); // st_mode
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), 0xF000); // S_IFMT
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0xA000); // S_IFLNK
    m.jcc(Cc::Ne, "bu_islnk_no");
    m.e.mov_r_imm32(R::rdx, 1);
    m.label("bu_islnk_no");
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jmp("bu_done");

    // 读链接：readlink(89)——返回链接**存储原文**（相对目标保持相对）；
    // 固定 4096 缓冲（Linux PATH_MAX−1 是链接目标上限），ret==bufsiz 视为
    // 静默截断即 die（man 页明言不补 NUL、小缓冲静默截断——不效仿）；
    // 非链接/不存在/权限一律「读链接失败」；非 UTF-8 die 非 UTF8。
    // 槽：-56 草稿 bytes；r8＝目标长（rt_utf8_ok/rt_str_new 均保全）。
    m.label("bu_rlnk");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_rlnk1");
    die_static(m, MSG_RDLK_ARGC);
    m.label("bu_rlnk1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rlnk2");
    die_typ_static(m, MSG_RDLK_TYPE, R::rax);
    m.label("bu_rlnk2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rlnk3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_rlnk3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax)); // 路径 C 串
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, 4096);
    m.call("rt_str_new"); // 草稿缓冲（返 bytes 指针）
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.mov_r(R::rsi, OpRm::Reg(R::rax));
    m.e.mov_r_imm32(R::rdx, 4096);
    m.e.mov_r_imm32(R::rax, 89); // readlink
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_rlnk_f"); // 负 errno → 失败
    m.e.mov_r(R::r8, OpRm::Reg(R::rax)); // 目标长
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r8), 4096);
    m.jcc(Cc::Eq, "bu_rlnk_f"); // 缓冲填满＝可能截断——防御式 die
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r(R::rsi, OpRm::Reg(R::r8));
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rlnk4");
    die_static(m, MSG_RDLK_UTF8);
    m.label("bu_rlnk4");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r11, OpRm::Reg(R::rax)); // 结果 bytes
    m.e.mov_r(R::rdx, OpRm::Reg(R::r8));
    m.e.mov_rm_r(mem(R::r11, -8), R::rdx); // len 域
    m.e.mov_r(R::rdi, OpRm::Reg(R::r11));
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.e.mov_r(R::rdx, OpRm::Reg(R::r8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rdx, OpRm::Reg(R::r11));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 16);
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.jmp("bu_done");
    m.label("bu_rlnk_f");
    die_static(m, MSG_RDLK_FAIL);

    // 文件大小：stat 视角（newfstatat flags=0 跟随链——与 是文件 同判）；
    // 失败 die「取大小失败」（Python getsize/Go Stat 同族——不静默）；
    // st_size@48（off_t i64）；目录/设备为系统相关值（Go FileInfo.Size 同注）。
    m.label("bu_fsz");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_fsz1");
    die_static(m, MSG_FS_ARGC);
    m.label("bu_fsz1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_fsz2");
    die_typ_static(m, MSG_FS_TYPE, R::rax);
    m.label("bu_fsz2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_fsz3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_fsz3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, 144);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags=0（跟随链）
    m.e.mov_r_imm32(R::rax, 262); // newfstatat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_fsz_f");
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_r(R::rdx, mem(R::rax, 48)); // st_size
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_fsz_f");
    die_static(m, MSG_FS_FAIL);

    // —— 修改时间（D181，第 62 对）：stat 跟随链（flags=0，与 文件大小 同视角）
    //    → st_mtim.tv_sec@88 / tv_nsec@96 → 亚秒浮点 Unix 秒（bu_ck 同式）。
    //    1970 前 sec 可负，nsec 恒非负——sec + nsec/1e9 仍正确；失败 die
    //    「取修改时间失败」。
    m.label("bu_mt");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_mt1");
    die_static(m, MSG_MT_ARGC);
    m.label("bu_mt1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_mt2");
    die_typ_static(m, MSG_MT_TYPE, R::rax);
    m.label("bu_mt2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_mt3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_mt3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, 144);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags=0（跟随链）
    m.e.mov_r_imm32(R::rax, 262); // newfstatat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_mt_f");
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.mov_r(R::r10, mem(R::r10, 88)); // st_mtim.tv_sec
    m.e.cvtsi2sd(X::x0, R::r10);
    m.e.mov_r(R::r10, mem(R::rbp, -56));
    m.e.mov_r(R::r10, mem(R::r10, 96)); // st_mtim.tv_nsec
    m.e.cvtsi2sd(X::x1, R::r10);
    m.e.mov_r_imm64(R::r10, 1e9f64.to_bits());
    m.e.movq_x_r(X::x2, R::r10);
    m.e.divsd(X::x1, X::x2);
    m.e.addsd(X::x0, X::x1);
    m.e.movq_r_x(R::r10, X::x0);
    m.e.mov_r(R::rdx, R::r10);
    m.e.mov_r_imm32(R::rax, TAG_FLT as i32);
    m.jmp("bu_done");
    m.label("bu_mt_f");
    die_static(m, MSG_MT_FAIL);

    // 改目录（D185，第 63 对）：chdir(80)（内核表 syscall_64.tbl 复核
    // 2026-11-12——79 getcwd 邻域互证）；进程级 cwd（Python os.chdir/
    // Go os.Chdir/Rust set_current_dir/Node process.chdir 公共面）；
    // 失败 die「改目录失败」（ENOENT/ENOTDIR/EACCES——改名失败 同名家族）；
    // 返回 空。后续相对路径由内核按新 cwd 解析（三端同此——宿主
    // set_current_dir 同 wraps chdir）。
    m.label("bu_cd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_cd1");
    die_static(m, MSG_CD_ARGC);
    m.label("bu_cd1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_cd2");
    die_typ_static(m, MSG_CD_TYPE, R::rax);
    m.label("bu_cd2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_cd3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_cd3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rax, 80); // chdir
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_cd_f");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.jmp("bu_done");
    m.label("bu_cd_f");
    die_static(m, MSG_CD_FAIL);

    // —— D193 权限谓词（64–66）——
    // 可读/可写/可执行：faccessat(AT_FDCWD=-100, 路径, mode, flags=0)——跟随链、
    // 真实 UID（Ruby *_real? 一套即足——无 setuid）；mode=R_OK(4)/W_OK(2)/X_OK(1)。
    // 返 0 → 真，其余（ENOENT/EACCES/断链/ELOOP）→ 假——谓词不 die 失败面
    // （判在 同族第五胎）。NUL 照 die（D091）。root 的 X_OK 特例（任一执行位
    // 或目录→真）随 faccessat 自动获得。三臂＝判在 bu_ex 同构，唯 mode 实参异。
    m.label("bu_rdbl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_rdbl1");
    die_static(m, MSG_RDBL_ARGC);
    m.label("bu_rdbl1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rdbl2");
    die_typ_static(m, MSG_RDBL_TYPE, R::rax);
    m.label("bu_rdbl2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rdbl3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_rdbl3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rdx, 4); // R_OK
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags = 0（跟随链）
    m.e.mov_r_imm32(R::rax, 269); // faccessat（内核表 syscall_64.tbl 房规复核）
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jcc(Cc::Ne, "bu_rdbl4"); // 非 0 → 假
    m.e.mov_r_imm32(R::rdx, 1); // 0 → 真
    m.label("bu_rdbl4");
    m.jmp("bu_done");
    m.label("bu_wrbl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_wrbl1");
    die_static(m, MSG_WRBL_ARGC);
    m.label("bu_wrbl1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_wrbl2");
    die_typ_static(m, MSG_WRBL_TYPE, R::rax);
    m.label("bu_wrbl2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_wrbl3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_wrbl3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rdx, 2); // W_OK
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags = 0（跟随链）
    m.e.mov_r_imm32(R::rax, 269); // faccessat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jcc(Cc::Ne, "bu_wrbl4"); // 非 0 → 假
    m.e.mov_r_imm32(R::rdx, 1); // 0 → 真
    m.label("bu_wrbl4");
    m.jmp("bu_done");
    m.label("bu_xecl");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_xecl1");
    die_static(m, MSG_XECL_ARGC);
    m.label("bu_xecl1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_xecl2");
    die_typ_static(m, MSG_XECL_TYPE, R::rax);
    m.label("bu_xecl2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_xecl3");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_xecl3");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_r(R::r9, OpRm::Reg(R::rax));
    m.e.mov_r(R::rdi, OpRm::Reg(R::r9));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rdi, -100); // AT_FDCWD
    m.e.mov_r(R::rsi, OpRm::Reg(R::r9));
    m.e.mov_r_imm32(R::rdx, 1); // X_OK
    m.e.alu_r_rm(AluOp::Xor, R::r10, OpRm::Reg(R::r10)); // flags = 0（跟随链）
    m.e.mov_r_imm32(R::rax, 269); // faccessat
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, TAG_BOOL as i32);
    m.jcc(Cc::Ne, "bu_xecl4"); // 非 0 → 假
    m.e.mov_r_imm32(R::rdx, 1); // 0 → 真
    m.label("bu_xecl4");
    m.jmp("bu_done");

    // —— D196 进程面（67）：运行 = pipe＋fork＋execve＋wait4 单管道捕获——
    // Elixir System.cmd 形：[出口码, 输出文]；stderr/stdin 透传；stdout 单管道
    // 捕获（父读至 EOF 再 wait——真内核并发排空无死锁）；v1 无 PATH 查找
    // （execve 直连——内核同形，记账 1.x）；spawn 失败 die「运行失败」
    // （slug 54）；输出严格 UTF-8；信号终止 → -(信号号)（Python 前例）；
    // argv[0]＝程序（Go/Python 惯例）；envp 继承（Envp 槽——D179）。
    // 帧槽（rt_builtin 96B 区 −8..−128）：−8 elem 终点／−16 argv 终点／
    // −24 chunk 长暂存／−32 chunk StrObj／−40..−16 结果 Vals／−48 游标A(fd0)／
    // −56 游标B(fd1)／−64 pid／−72 status／−80 out StrObj／−88 64KB buf／
    // −96 argv 块／−104 path NUL bytes／−112 elems／−120 n。
    // 依赖：bump 不回收 ⇒ rt_str_new 新块零填充（NUL 终结字节——S5-7 open
    // 四点既定先例；argv NULL 额外显式写防御）。
    m.label("bu_run");
    // D201：argc 门 2..5（签名 2→4→5——环境表／目录／输入尾参可省）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::B, "bu_runX");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 5);
    m.jcc(Cc::A, "bu_runX");
    m.jmp("bu_run1");
    m.label("bu_runX");
    die_static(m, MSG_RUN_ARGC);
    m.label("bu_run1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_run2");
    die_typ_static(m, MSG_RUN_TYPE, R::rax);
    m.label("bu_run2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_run3");
    die_typ_static(m, MSG_RUN_ATYPE, R::rax);
    m.label("bu_run3");
    // 第 5 参输入 fd 槽（-80）初始 −1＝未喂料；父进程 out 前先 close 再复用该槽
    m.e.mov_r_imm32(R::r10, -1);
    m.e.mov_rm_r(mem(R::rbp, -80), R::r10);
    // 快照（r14/r15 跨 call 不作假设——房规）：ArrObj／n／elems／终点
    m.e.mov_r(R::r9, mem(R::r14, -8));
    m.e.mov_r(R::rax, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax); // n
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax); // elems
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::r10, mem(R::rbp, -120));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -8), R::rax); // elem 终点
    m.label("bu_run4");
    // 程序路径 NUL 检查＋NUL 终结草稿 → −104（r15＝args[0].StrObj）
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_run5");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_run5");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.label("bu_run4d");
    // D201 目录面（第 4 参，argc==4）：TAG_STR → NUL 检查 → NUL 草稿 → −72。
    // 目录给出＝子进程 chdir 后 execve——程序相对路径相对目录解析
    // （Python/Go 同判；预检 faccessat(dirfd,…) 与之同一条解析路径）。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 4);
    m.jcc(Cc::B, "bu_run5x");
    m.e.mov_r(R::rax, mem(R::r14, -48)); // args[3] tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_run4d1");
    die_typ_static(m, MSG_RUN_DTYPE, R::rax);
    m.label("bu_run4d1");
    m.e.mov_r(R::r15, mem(R::r14, -40)); // 目录 StrObj
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_run4d2");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_run4d2");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.label("bu_run5x");
    // argv 块：(n+2)×8B 新块（尾 NULL 显式写）→ −96；写游标 −48；终点 −16
    m.e.mov_r(R::rdi, mem(R::rbp, -120));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 3);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 写游标＝块首
    m.e.mov_r(R::r10, mem(R::rbp, -120));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 3);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -16), R::r10); // argv 终点
    // argv[0] = path NUL bytes
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 8);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.label("bu_run7");
    // 逐参数：类型+NUL 检查→NUL 终结拷贝→写 argv（游标 −112 elem／−48 argv）
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::r10, mem(R::rbp, -8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
    m.jcc(Cc::Ae, "bu_run8");
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_run7s");
    die_typ_static(m, MSG_RUN_ETYP, R::rax);
    m.label("bu_run7s");
    m.e.mov_r(R::r15, mem(R::rbp, -112));
    m.e.mov_r(R::r15, mem(R::r15, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_run7c");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_run7c");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.mov_r(R::r10, mem(R::rbp, -32));
    m.e.mov_rm_r(mem(R::rax, 0), R::r10);
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 8);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 16);
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.jmp("bu_run7");
    m.label("bu_run8");
    // argv NULL 终结（显式写防御——execve 内核走链直到 NULL）
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    m.label("bu_rune0");
    // —— D201 环境表（第 3 参）：继承＋覆盖合并——局部链，父进程环境零变动 ——
    // 继承表复制进局部链 → 名值对逐条「名=值\0」草稿：扫局部链同名（项名前缀
    // 至 = 与草稿名逐字节比）→ 命中覆盖保位置／未中追加末尾；重复名值对后者胜
    // （Go last-wins）。终局 envp → −120（execve 消费）。
    // 槽：−8 对终点／−24 名 obj／−32 草稿 bytes／−48 值 obj／−56 局部链基址／
    // −64 继承项数·已用数／−112 对游标／−120 对数→终局 envp（argv n 死后复用）。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::B, "bu_runez");
    m.e.mov_r(R::rax, mem(R::r14, -32)); // args[2] tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Eq, "bu_runez");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_rune1");
    die_typ_static(m, MSG_RUN_PTYP, R::rax);
    m.label("bu_rune1");
    // 对表快照：n → −120、游标 → −112、终点 → −8
    m.e.mov_r(R::r9, mem(R::r14, -24)); // args[2] obj
    m.e.mov_r(R::rax, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax);
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.e.mov_r(R::r10, mem(R::rbp, -120));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -8), R::rax);
    // 继承项数 → −64
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::r15, mem(R::r10, 0));
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("bu_rune2");
    m.e.mov_r(R::rcx, mem(R::r15, 0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 8);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_rune3");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bu_rune2");
    m.label("bu_rune3");
    m.e.mov_rm_r(mem(R::rbp, -64), R::r8);
    // 局部链 (继承项数 + 对数 + 2)×8 → −56；复制继承表指针
    m.e.mov_r(R::rdi, mem(R::rbp, -64));
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::rbp, -120));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 3);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.mov_r_sym(R::rsi, DataSym::Envp);
    m.e.mov_r(R::rsi, mem(R::rsi, 0));
    m.e.mov_r(R::rdx, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.call("rt_memcpy");
    m.label("bu_rune4"); // 对循环
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::r10, mem(R::rbp, -8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
    m.jcc(Cc::Ae, "bu_rune9");
    m.e.mov_r(R::r9, mem(R::rbp, -112));
    m.e.mov_r(R::r9, mem(R::r9, 0)); // 对 item tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r9), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_rune5");
    die_typ_static(m, MSG_RUN_PITYP, R::r9);
    m.label("bu_rune5");
    // 对 obj：恰 2 元素门
    m.e.mov_r(R::r9, mem(R::rbp, -112));
    m.e.mov_r(R::r9, mem(R::r9, 8));
    m.e.mov_r(R::rcx, mem(R::r9, 8));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
    m.jcc(Cc::Eq, "bu_rune6");
    die_static(m, MSG_RUN_PITEM);
    m.label("bu_rune6");
    // 名/值 Val：元素块 obj+24，elem0 tag@+0 payload@+8、elem1 tag@+16 payload@+24
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rune7");
    die_typ_static(m, MSG_RUN_PNTYP, R::rax);
    m.label("bu_rune7");
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax); // 名 obj
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 16)); // elem1 tag（元素块 +16）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_rune7a");
    die_typ_static(m, MSG_RUN_PVTYP, R::rax);
    m.label("bu_rune7a");
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 24)); // elem1 payload（元素块 +24）
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 值 obj
    // 名验：非空／无 NUL／无 =（D200 同律同文——零新 slug）
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "bu_rune7b");
    die_static(m, MSG_ENV_EMPTY);
    m.label("bu_rune7b");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rune7c");
    die_static(m, MSG_ENV_NUL);
    m.label("bu_rune7c");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.label("bu_rune7d");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_rune7f");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_rune7e");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("bu_rune7d");
    m.label("bu_rune7e");
    die_static(m, MSG_ENV_EQ);
    m.label("bu_rune7f");
    // 值验 NUL（空文字＝合法值——POSIX "NAME=" 条目，原生照写）
    m.e.mov_r(R::r15, mem(R::rbp, -48));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_rune8");
    die_static(m, MSG_ENV_NUL);
    m.label("bu_rune8");
    // 草稿「名=值\0」（bu_se 同手法）：rt_str_new(名长+值长+2)
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::r9, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::r10, mem(R::rbp, -32));
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r15, 8));
    m.e.mov_r_imm32(R::rax, 61);
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r9, 16));
    m.e.mov_r(R::rdx, mem(R::r9, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::r10, mem(R::rbp, -32));
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r9, 8));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    // 扫局部链（无 call——寄存器游走）：项名前缀＝草稿名 → 覆盖；游尽 → 追加
    m.e.mov_r(R::rdi, mem(R::rbp, -56)); // 项游标（基址起）
    m.e.mov_r(R::r9, mem(R::rbp, -64)); // 剩余项数
    m.label("bu_runef");
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "bu_runea");
    m.e.mov_r(R::rcx, mem(R::rdi, 0)); // 项 char*
    m.e.mov_r(R::rsi, mem(R::rbp, -32)); // 草稿 bytes（＝名头）
    m.e.mov_r(R::r10, mem(R::rbp, -24));
    m.e.mov_r(R::r10, mem(R::r10, 8)); // 名长
    m.label("bu_runec");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "bu_runed");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_runeg"); // 项名先尽 → 未中
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rsi, 0)); // 草稿字节——字节形仅 al/cl/dl/bl（dl）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Ne, "bu_runeg");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("bu_runec");
    m.label("bu_runed"); // 名字节尽：项此位须 '='（项名长于名 → 未中）
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_runem");
    m.label("bu_runeg"); // 未中 → 下项
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.jmp("bu_runef");
    m.label("bu_runem"); // 命中：覆盖保位置
    m.e.mov_r(R::rax, mem(R::rbp, -32));
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.jmp("bu_runen");
    m.label("bu_runea"); // 未中：追加末尾（rdi 已指首空槽）
    m.e.mov_r(R::rax, mem(R::rbp, -32));
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.e.mov_r(R::r8, mem(R::rbp, -64));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.e.mov_rm_r(mem(R::rbp, -64), R::r8);
    m.label("bu_runen"); // 下一条目
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 16);
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.jmp("bu_rune4");
    m.label("bu_rune9"); // 对尽：NULL 收尾＋终局 envp → −120
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r(R::r8, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r8), 3);
    m.e.alu_r_rm(AluOp::Add, R::rdi, OpRm::Reg(R::r8));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax);
    m.jmp("bu_run6");
    m.label("bu_runez"); // 无环境表／空：envp＝[Envp] 直写 −120
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::rax, mem(R::r10, 0));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax);
    m.jmp("bu_run6");
    m.label("bu_run6");
    // 第 5 参 输入（文字/空）：纯输入先验（D214 同律）→ memfd_create + 写全 +
    // lseek(0) 作 stdin 常规文件；子 dup2(fd,0) 后读至 EOF（无管道并发泵/无死锁）。
    // 空 或缺省仍 stdin 透传（旧语义逐字节不变）。memfd fd 存 −80，父 out 前复用。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 5);
    m.jcc(Cc::Ne, "bu_runi_done");
    m.e.mov_r(R::rax, mem(R::r14, -64)); // args[4] tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Eq, "bu_runi_done");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_runi_str");
    die_typ_static(m, MSG_RUN_ITYP, R::rax);
    m.label("bu_runi_str");
    // name "i\0" 写 −112（8B 存 rax=105：0x69 0 0 0 0 0 0 0——帧内草稿槽）
    m.e.mov_r_imm32(R::rax, 105);
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, -112));
    m.e.mov_r_imm32(R::rsi, 0);
    m.e.mov_r_imm32(R::rax, 319); // memfd_create
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_runi_fail");
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax);
    // r15=输入 StrObj*；r8=余长；r9=游标（syscall 仅 clobber rax/rcx/r11）
    m.e.mov_r(R::r15, mem(R::r14, -56));
    m.e.mov_r(R::r8, mem(R::r15, 8));
    m.e.lea_r_m(R::r9, Mem::disp(R::r15, 16));
    m.label("bu_runi_w");
    m.e.test_rm_r(OpRm::Reg(R::r8), R::r8);
    m.jcc(Cc::Eq, "bu_runi_seek");
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r(R::rsi, R::r9);
    m.e.mov_r(R::rdx, R::r8);
    m.e.mov_r_imm32(R::rax, 1); // write
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_runi_fail");
    m.jcc(Cc::Eq, "bu_runi_fail");
    m.e.alu_r_rm(AluOp::Add, R::r9, R::rax);
    m.e.alu_r_rm(AluOp::Sub, R::r8, R::rax);
    m.jmp("bu_runi_w");
    m.label("bu_runi_seek");
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r_imm32(R::rsi, 0);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::rax, 8); // lseek SEEK_SET 0
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_runi_fail");
    m.jmp("bu_runi_done");
    m.label("bu_runi_fail");
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_runi_done");
    // D214 预检移到环境校验之后：先验纯输入（argv/env 类型/NUL）再做 OS 操作
    //（宿主 spawn_args 同序——MSVC _spawnle/Python Popen/Node 先验参数再 spawn；
    // 曾预检在前致坏环境＋坏程序报「运行失败」与宿主环境类型错分裂，D176）。
    // faccessat(X_OK)——不存在/不可执行先 die（TOCTOU 家族——判在 同立场）。
    // 目录给出＝先 open(目录, O_DIRECTORY)——失败 die「运行目录无效」；fd 相对
    // 预检与子 chdir+execve 同一条解析路径（立法 4）。
    // argc>=4（4＝[..环境,目录]；5＝再加输入）皆可带目录。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 4);
    m.jcc(Cc::B, "bu_run6n");
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.e.mov_r_imm32(R::rsi, 0x10000); // O_RDONLY|O_DIRECTORY
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r_imm32(R::rax, 2);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ge, "bu_run6d");
    die_static(m, MSG_RUN_DIR);
    m.label("bu_run6d");
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // 目录 fd
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, mem(R::rbp, -104));
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::r10, 0);
    m.e.mov_r_imm32(R::rax, 269);
    m.e.syscall();
    m.e.mov_r(R::r9, R::rax); // 结果越过 close 存活
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.e.mov_r(R::rax, R::r9);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_runp");
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_run6n");
    // 预检（无目录）：faccessat(AT_FDCWD, path, X_OK, 0)
    m.e.mov_r_imm32(R::rdi, -100);
    m.e.mov_r(R::rsi, mem(R::rbp, -104));
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::r10, 0);
    m.e.mov_r_imm32(R::rax, 269);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_runp");
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_runp"); // pipe 入口（D201 环境相汇入——勿跳 bu_run9＝拆分后标签）
    // pipe(fds)——fds 草稿：rt_str_new(8)（新块零填充）；块址落 −112
    m.e.mov_r_imm32(R::rdi, 8);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.mov_r_imm32(R::rax, 22);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_run9");
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_run9");
    // 拆 fd 对：低 32＝读端 −48，高 32＝写端 −56（句柄全程干净 qword）
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.mov_r(R::r10, R::rax);
    // 低 32 位提取：shl 32＋shr 32（AND r64, imm32 符号扩展——掩不掉高位！）
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.shr_rm_imm8(OpRm::Reg(R::r10), 32);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -56), R::r10);
    // D213 error pipe：pipe2(fds, O_CLOEXEC)——execve 成功两端随 exec 自闭
    //（POSIX FD_CLOEXEC verbatim）→ 父读 EOF＝真出口；失败子写 errno(4B)→
    // 父精确 die「运行失败」——真 exit 127 混淆面清偿（D196 记账）
    m.e.mov_r_imm32(R::rdi, 8);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax); // 复用 −112 草稿槽（stdout pipe 已拆净）
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.mov_r_imm32(R::rsi, 0x80000); // O_CLOEXEC
    m.e.mov_r_imm32(R::rax, 293); // pipe2
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_run9e");
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_run9e");
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.mov_r(R::r10, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.shr_rm_imm8(OpRm::Reg(R::r10), 32);
    m.e.mov_rm_r(mem(R::rbp, -128), R::rax); // errfd 读端（父持）
    m.e.mov_rm_r(mem(R::rbp, -136), R::r10); // errfd 写端（子持——CLOEXEC）
    // fork
    m.e.mov_r_imm32(R::rax, 57);
    m.e.syscall();
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Eq, "bu_runc");
    m.e.mov_r(R::r10, R::rax);
    // D200 修（D196 遗留暗伤）：fork 的 pid 必须入帧槽——wait4 读 [rbp-64]，
    // 曾从未写入、靠帧残留（-1 时 wait4(-1) 偶然等到任意子）工作；setenv 用
    // 同槽写 n 后暴露 ECHILD（真机「运行失败」）。显式存 pid，wait4 精确等待。
    m.e.mov_rm_r(mem(R::rbp, -64), R::r10);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), -1);
    m.jcc(Cc::Ne, "bu_runp1");
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_runc");
    // 子：dup2(写端,1)→close(读端)→close(写端)→（目录给出）chdir→execve→
    // （失败）_exit(127)；chdir 失败 _exit(126)（TOCTOU 残面——预检已过）
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r_imm32(R::rsi, 1);
    m.e.mov_r_imm32(R::rax, 33);
    m.e.syscall();
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.e.mov_r(R::rdi, mem(R::rbp, -128)); // D213：errpipe 读端——子即闭
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    // 输入 memfd → fd0（dup2）＋关原 fd（不泄；−80＝−1 则跳过）
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdi), -1);
    m.jcc(Cc::Eq, "bu_runci_skip");
    m.e.mov_r_imm32(R::rsi, 0);
    m.e.mov_r_imm32(R::rax, 33);
    m.e.syscall();
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.label("bu_runci_skip");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 4);
    m.jcc(Cc::B, "bu_runcx");
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.e.mov_r_imm32(R::rax, 80); // chdir
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_runcx");
    // chdir 失败：errno 写 error pipe（neg→槽→write 4B）→ _exit(126)
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -144), R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -136));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -144));
    m.e.mov_r_imm32(R::rdx, 4);
    m.e.mov_r_imm32(R::rax, 1); // write
    m.e.syscall();
    m.e.mov_r_imm32(R::rdi, 126);
    m.e.mov_r_imm32(R::rax, 60);
    m.e.syscall();
    m.label("bu_runcx");
    m.e.mov_r(R::rdi, mem(R::rbp, -104)); // 程序原文——相对者随子 cwd 解析
    m.e.mov_r(R::rsi, mem(R::rbp, -96));
    m.e.mov_r(R::rdx, mem(R::rbp, -120)); // 终局 envp（D201：局部链或 [Envp]）
    m.e.mov_r_imm32(R::rax, 59);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_rune");
    // execve 失败：errno 写 error pipe → _exit(127)
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -144), R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -136));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -144));
    m.e.mov_r_imm32(R::rdx, 4);
    m.e.mov_r_imm32(R::rax, 1); // write
    m.e.syscall();
    m.e.mov_r_imm32(R::rdi, 127);
    m.e.mov_r_imm32(R::rax, 60);
    m.e.syscall();
    m.label("bu_rune");
    m.label("bu_runp1");
    // 父：close(errpipe 写端)→close(stdout 写端)→out=空串→buf 64KB→读至 EOF
    //（rt_str_cat 逐段累计）→wait4→errpipe 裁决——errpipe 写端不先关则
    // exec 成功面 EOF 永不到达（死锁）
    m.e.mov_r(R::rdi, mem(R::rbp, -136));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    // 父关输入 fd（若在）；随后 −80 改写为 out StrObj
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdi), -1);
    m.jcc(Cc::Eq, "bu_runpi_skip");
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.label("bu_runpi_skip");
    m.e.mov_r_imm32(R::rdi, 0);
    m.call("rt_str_new");
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 16);
    m.e.mov_rm_r(mem(R::rbp, -80), R::r10);
    m.e.mov_r_imm32(R::rdi, 65536);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax);
    m.label("bu_runr1");
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.e.mov_r(R::rsi, mem(R::rbp, -88));
    m.e.mov_r_imm32(R::rdx, 65536);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_runrf");
    m.jcc(Cc::Eq, "bu_runw");
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax); // 本段长
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.mov_r(R::rsi, mem(R::rbp, -88));
    m.e.mov_r(R::rdx, mem(R::rbp, -24));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -32));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 16);
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax); // chunk StrObj
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r(R::rsi, mem(R::rbp, -32));
    m.call("rt_str_cat");
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax);
    m.jmp("bu_runr1");
    m.label("bu_runrf");
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_runw");
    // wait4(pid, &status, 0, NULL)
    m.e.mov_r(R::rdi, mem(R::rbp, -64));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -72));
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.mov_r_imm32(R::r10, 0);
    m.e.mov_r_imm32(R::rax, 61);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "bu_runrf");
    // D213：error pipe 裁决（rax 死区——status 已存 −72）——EOF(0)＝exec 成功
    // 真出口；4B（errno 面）/负 read 错＝失败 → die「运行失败」（真 exit 127
    // 混淆面清偿——D196 记账）
    m.e.mov_r(R::rdi, mem(R::rbp, -128));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -144));
    m.e.mov_r_imm32(R::rdx, 4);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_runep");
    m.e.mov_r(R::rdi, mem(R::rbp, -128));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    die_static(m, MSG_RUN_FAIL);
    m.label("bu_runep");
    m.e.mov_r(R::rdi, mem(R::rbp, -128));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.e.mov_r(R::rax, mem(R::rbp, -72)); // wait4 已写满 4B；只消费低 16 位
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::r10), 0x7f);
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Ne, "bu_runsig");
    // WEXITSTATUS = (status >> 8) & 0xff
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 8);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), 0xff);
    m.jmp("bu_runcd");
    m.label("bu_runsig");
    // 信号终止 → -(信号号)（Python 前例）
    m.e.mov_r(R::rax, R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_r(R::rax, R::rcx);
    m.label("bu_runcd");
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax); // code（Vals[0].payload 位）
    // close(读端)
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    // D198：输出严格 UTF-8（D090 家族）——曾只读原始字节，非法 UTF-8 直通
    // 成字符串（`printf '\377'` 实测长 1、转码报「单字符文字」；宿主
    // String::from_utf8 已 die——四路分裂）。子已回收、读端已关，此处验最稳。
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r(R::rsi, mem(R::rdi, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 16);
    m.call("rt_utf8_ok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_runutf8");
    die_static(m, MSG_RUN_UTF8);
    m.label("bu_runutf8");
    // 结果 Vals 降序（rt_arr_new 契约：src＝末元素，elem i 于 src−16i）：
    // −40 out tag／−32 out payload／−24 code tag／−16 code payload；src 指 −24
    // ⇒ elem0＝{INT, code}、elem1＝{STR, out} —— 成品 [码, 输出]
    m.e.mov_r_imm32(R::rax, TAG_STR as i32);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -80)); // out
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.mov_r_imm32(R::rdi, 2);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -24));
    m.call("rt_arr_new");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_ARR as i32);
    m.jmp("bu_done");

    m.label("bu_exit");
    // —— D213：出口（第 70 对）——校验区＝rt_run 的 bu_run1..bu_runp 同位转录
    //（EXX 静文——消息名 出口；MSG_PATH_NUL/ENV_NUL 共享）；marshaling 无消息
    // 面共享同构。尾＝无 fork 无 pipe：O_DIRECTORY 预检＋faccessat 预检过 →
    // （目录）chdir→execve 直连——成功无返回（POSIX verbatim），失败 die
    // 「出口失败」（可接住——p 族落 shell 陷阱裁弃）。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::B, "bu_exiX");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 4);
    m.jcc(Cc::A, "bu_exiX");
    m.jmp("bu_exi1");
    m.label("bu_exiX");
    die_static(m, MSG_EXX_ARGC);
    m.label("bu_exi1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_exi2");
    die_typ_static(m, MSG_EXX_TYPE, R::rax);
    m.label("bu_exi2");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_exi3");
    die_typ_static(m, MSG_EXX_ATYPE, R::rax);
    m.label("bu_exi3");
    // 快照（r14/r15 跨 call 不作假设——房规）：ArrObj／n／elems／终点
    m.e.mov_r(R::r9, mem(R::r14, -8));
    m.e.mov_r(R::rax, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax); // n
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax); // elems
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::r10, mem(R::rbp, -120));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -8), R::rax); // elem 终点
    m.label("bu_exi4");
    // 程序路径 NUL 检查＋NUL 终结草稿 → −104（r15＝args[0].StrObj）
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_exi5");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_exi5");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.label("bu_exi4d");
    // D201 目录面（第 4 参，argc==4）：TAG_STR → NUL 检查 → NUL 草稿 → −72。
    // 目录给出＝子进程 chdir 后 execve——程序相对路径相对目录解析
    // （Python/Go 同判；预检 faccessat(dirfd,…) 与之同一条解析路径）。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 4);
    m.jcc(Cc::B, "bu_exi5x");
    m.e.mov_r(R::rax, mem(R::r14, -48)); // args[3] tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_exi4d1");
    die_typ_static(m, MSG_EXX_DTYPE, R::rax);
    m.label("bu_exi4d1");
    m.e.mov_r(R::r15, mem(R::r14, -40)); // 目录 StrObj
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_exi4d2");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_exi4d2");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.label("bu_exi5x");
    // argv 块：(n+2)×8B 新块（尾 NULL 显式写）→ −96；写游标 −48；终点 −16
    m.e.mov_r(R::rdi, mem(R::rbp, -120));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 3);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 写游标＝块首
    m.e.mov_r(R::r10, mem(R::rbp, -120));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 3);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -16), R::r10); // argv 终点
    // argv[0] = path NUL bytes
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 8);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.label("bu_exi7");
    // 逐参数：类型+NUL 检查→NUL 终结拷贝→写 argv（游标 −112 elem／−48 argv）
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::r10, mem(R::rbp, -8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
    m.jcc(Cc::Ae, "bu_exi8");
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_exi7s");
    die_typ_static(m, MSG_EXX_ETYP, R::rax);
    m.label("bu_exi7s");
    m.e.mov_r(R::r15, mem(R::rbp, -112));
    m.e.mov_r(R::r15, mem(R::r15, 8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_exi7c");
    die_static(m, MSG_PATH_NUL);
    m.label("bu_exi7c");
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.mov_r(R::r10, mem(R::rbp, -32));
    m.e.mov_rm_r(mem(R::rax, 0), R::r10);
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 8);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 16);
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.jmp("bu_exi7");
    m.label("bu_exi8");
    // argv NULL 终结（显式写防御——execve 内核走链直到 NULL）
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rax);
    m.label("bu_exie0");
    // —— D201 环境表（第 3 参）：继承＋覆盖合并——局部链，父进程环境零变动 ——
    // 继承表复制进局部链 → 名值对逐条「名=值\0」草稿：扫局部链同名（项名前缀
    // 至 = 与草稿名逐字节比）→ 命中覆盖保位置／未中追加末尾；重复名值对后者胜
    // （Go last-wins）。终局 envp → −120（execve 消费）。
    // 槽：−8 对终点／−24 名 obj／−32 草稿 bytes／−48 值 obj／−56 局部链基址／
    // −64 继承项数·已用数／−112 对游标／−120 对数→终局 envp（argv n 死后复用）。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::B, "bu_exiez");
    m.e.mov_r(R::rax, mem(R::r14, -32)); // args[2] tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Eq, "bu_exiez");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_exie1");
    die_typ_static(m, MSG_EXX_PTYP, R::rax);
    m.label("bu_exie1");
    // 对表快照：n → −120、游标 → −112、终点 → −8
    m.e.mov_r(R::r9, mem(R::r14, -24)); // args[2] obj
    m.e.mov_r(R::rax, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax);
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.e.mov_r(R::r10, mem(R::rbp, -120));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -8), R::rax);
    // 继承项数 → −64
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::r15, mem(R::r10, 0));
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("bu_exie2");
    m.e.mov_r(R::rcx, mem(R::r15, 0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 8);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_exie3");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bu_exie2");
    m.label("bu_exie3");
    m.e.mov_rm_r(mem(R::rbp, -64), R::r8);
    // 局部链 (继承项数 + 对数 + 2)×8 → −56；复制继承表指针
    m.e.mov_r(R::rdi, mem(R::rbp, -64));
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::rbp, -120));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 3);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.mov_r_sym(R::rsi, DataSym::Envp);
    m.e.mov_r(R::rsi, mem(R::rsi, 0));
    m.e.mov_r(R::rdx, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 3);
    m.call("rt_memcpy");
    m.label("bu_exie4"); // 对循环
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.mov_r(R::r10, mem(R::rbp, -8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
    m.jcc(Cc::Ae, "bu_exie9");
    m.e.mov_r(R::r9, mem(R::rbp, -112));
    m.e.mov_r(R::r9, mem(R::r9, 0)); // 对 item tag
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r9), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_exie5");
    die_typ_static(m, MSG_EXX_PITYP, R::r9);
    m.label("bu_exie5");
    // 对 obj：恰 2 元素门
    m.e.mov_r(R::r9, mem(R::rbp, -112));
    m.e.mov_r(R::r9, mem(R::r9, 8));
    m.e.mov_r(R::rcx, mem(R::r9, 8));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
    m.jcc(Cc::Eq, "bu_exie6");
    die_static(m, MSG_EXX_PITEM);
    m.label("bu_exie6");
    // 名/值 Val：元素块 obj+24，elem0 tag@+0 payload@+8、elem1 tag@+16 payload@+24
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_exie7");
    die_typ_static(m, MSG_EXX_PNTYP, R::rax);
    m.label("bu_exie7");
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 8));
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax); // 名 obj
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 16)); // elem1 tag（元素块 +16）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_exie7a");
    die_typ_static(m, MSG_EXX_PVTYP, R::rax);
    m.label("bu_exie7a");
    m.e.mov_r(R::rax, mem(R::r9, 24));
    m.e.mov_r(R::rax, mem(R::rax, 24)); // elem1 payload（元素块 +24）
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 值 obj
    // 名验：非空／无 NUL／无 =（D200 同律同文——零新 slug）
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "bu_exie7b");
    die_static(m, MSG_ENV_EMPTY);
    m.label("bu_exie7b");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_exie7c");
    die_static(m, MSG_ENV_NUL);
    m.label("bu_exie7c");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rcx, mem(R::r15, 8));
    m.label("bu_exie7d");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bu_exie7f");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_exie7e");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("bu_exie7d");
    m.label("bu_exie7e");
    die_static(m, MSG_ENV_EQ);
    m.label("bu_exie7f");
    // 值验 NUL（空文字＝合法值——POSIX "NAME=" 条目，原生照写）
    m.e.mov_r(R::r15, mem(R::rbp, -48));
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rsi, mem(R::r15, 8));
    m.call("rt_nul_free");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_exie8");
    die_static(m, MSG_ENV_NUL);
    m.label("bu_exie8");
    // 草稿「名=值\0」（bu_se 同手法）：rt_str_new(名长+值长+2)
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.mov_r(R::rdi, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::r9, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.call("rt_str_new");
    m.e.mov_rm_r(mem(R::rbp, -32), R::rax);
    m.e.mov_r(R::rdi, OpRm::Reg(R::rax));
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r15, 16));
    m.e.mov_r(R::rdx, mem(R::r15, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::r10, mem(R::rbp, -32));
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r15, 8));
    m.e.mov_r_imm32(R::rax, 61);
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.lea_r_m(R::rsi, Mem::disp(R::r9, 16));
    m.e.mov_r(R::rdx, mem(R::r9, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::r10, mem(R::rbp, -32));
    m.e.mov_r(R::r15, mem(R::rbp, -24));
    m.e.mov_r(R::r9, mem(R::rbp, -48));
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r15, 8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_r_rm(AluOp::Add, R::r10, mem(R::r9, 8));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    // 扫局部链（无 call——寄存器游走）：项名前缀＝草稿名 → 覆盖；游尽 → 追加
    m.e.mov_r(R::rdi, mem(R::rbp, -56)); // 项游标（基址起）
    m.e.mov_r(R::r9, mem(R::rbp, -64)); // 剩余项数
    m.label("bu_exief");
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "bu_exiea");
    m.e.mov_r(R::rcx, mem(R::rdi, 0)); // 项 char*
    m.e.mov_r(R::rsi, mem(R::rbp, -32)); // 草稿 bytes（＝名头）
    m.e.mov_r(R::r10, mem(R::rbp, -24));
    m.e.mov_r(R::r10, mem(R::r10, 8)); // 名长
    m.label("bu_exiec");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "bu_exied");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_exieg"); // 项名先尽 → 未中
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rsi, 0)); // 草稿字节——字节形仅 al/cl/dl/bl（dl）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Ne, "bu_exieg");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("bu_exiec");
    m.label("bu_exied"); // 名字节尽：项此位须 '='（项名长于名 → 未中）
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 61);
    m.jcc(Cc::Eq, "bu_exiem");
    m.label("bu_exieg"); // 未中 → 下项
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.jmp("bu_exief");
    m.label("bu_exiem"); // 命中：覆盖保位置
    m.e.mov_r(R::rax, mem(R::rbp, -32));
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.jmp("bu_exien");
    m.label("bu_exiea"); // 未中：追加末尾（rdi 已指首空槽）
    m.e.mov_r(R::rax, mem(R::rbp, -32));
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.e.mov_r(R::r8, mem(R::rbp, -64));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.e.mov_rm_r(mem(R::rbp, -64), R::r8);
    m.label("bu_exien"); // 下一条目
    m.e.mov_r(R::rax, mem(R::rbp, -112));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 16);
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.jmp("bu_exie4");
    m.label("bu_exie9"); // 对尽：NULL 收尾＋终局 envp → −120
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.mov_r(R::r8, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r8), 3);
    m.e.alu_r_rm(AluOp::Add, R::rdi, OpRm::Reg(R::r8));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax);
    m.jmp("bu_exi6");
    m.label("bu_exiez"); // 无环境表／空：envp＝[Envp] 直写 −120
    m.mov_r_sym(R::r10, DataSym::Envp);
    m.e.mov_r(R::rax, mem(R::r10, 0));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax);
    m.jmp("bu_exi6");
    m.label("bu_exi6");
    // D214 预检移到环境校验之后：先验纯输入（argv/env 类型/NUL）再做 OS 操作
    //（宿主 spawn_args 同序——MSVC _spawnle/Python Popen/Node 先验参数再 spawn；
    // 曾预检在前致坏环境＋坏程序报「出口失败」与宿主环境类型错分裂，D176）。
    // faccessat(X_OK)——不存在/不可执行先 die（TOCTOU 家族——判在 同立场）。
    // 目录给出＝先 open(目录, O_DIRECTORY)——失败 die「出口目录无效」；fd 相对
    // 预检与 chdir+execve 同一条解析路径（立法 4）。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 4);
    m.jcc(Cc::Ne, "bu_exi6n");
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.e.mov_r_imm32(R::rsi, 0x10000); // O_RDONLY|O_DIRECTORY
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r_imm32(R::rax, 2);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ge, "bu_exi6d");
    die_static(m, MSG_EXX_DIR);
    m.label("bu_exi6d");
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // 目录 fd
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, mem(R::rbp, -104));
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::r10, 0);
    m.e.mov_r_imm32(R::rax, 269);
    m.e.syscall();
    m.e.mov_r(R::r9, R::rax); // 结果越过 close 存活
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r_imm32(R::rax, 3);
    m.e.syscall();
    m.e.mov_r(R::rax, R::r9);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_exip");
    die_static(m, MSG_EXX_FAIL);
    m.label("bu_exi6n");
    // 预检（无目录）：faccessat(AT_FDCWD, path, X_OK, 0)
    m.e.mov_r_imm32(R::rdi, -100);
    m.e.mov_r(R::rsi, mem(R::rbp, -104));
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.mov_r_imm32(R::r10, 0);
    m.e.mov_r_imm32(R::rax, 269);
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_exip");
    die_static(m, MSG_EXX_FAIL);
    m.label("bu_exip");
    // 直连执行：目录给出（argc==4——草稿 −72）→ chdir（TOCTOU 残面失败＝
    // 出口失败——预检已过）；execve 成功＝映像覆盖（不归）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 4);
    m.jcc(Cc::Ne, "bu_exigo");
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.e.mov_r_imm32(R::rax, 80); // chdir
    m.e.syscall();
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_exigo");
    die_static(m, MSG_EXX_FAIL);
    m.label("bu_exigo");
    m.e.mov_r(R::rdi, mem(R::rbp, -104)); // 程序原文——相对者随 cwd 解析
    m.e.mov_r(R::rsi, mem(R::rbp, -96));
    m.e.mov_r(R::rdx, mem(R::rbp, -120));
    m.e.mov_r_imm32(R::rax, 59);
    m.e.syscall();
    // 返回＝失败（rax 负 errno）→ 干净 die（可接住）
    die_static(m, MSG_EXX_FAIL);
    m.label("bu_ws");
    // —— 写错流（D170，第 47 对）：文字原样写 stderr（不补 \n）；返回 空 ——
    // 槽：-40 消息 StrObj*；rt_write 自身对不可恢复写失败 exit(127)——
    // stderr 恒开的 fd 2，无独立错误码。Go fmt.Fprint(os.Stderr,…) 同判。
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_ws1");
    die_static(m, MSG_WS_ARGC);
    m.label("bu_ws1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_ws2");
    die_typ_static(m, MSG_WS_TYPE, R::rax);
    m.label("bu_ws2");
    m.e.mov_r(R::rax, mem(R::r14, 8));
    m.e.mov_r(R::rdx, mem(R::rax, 8));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rax, 16));
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_write");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.jmp("bu_done");

    // —— 转码（D072）：转码(c) → 码点整数；与 字符 互逆。单字符文字才受——
    // 槽：r15=StrObj*；r10=字节长；r11=字节基址；rax=首字节/码点；rcx=续位暂存
    m.label("bu_od");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_od1");
    die_static(m, MSG_OD_ARGC);
    m.label("bu_od1");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_od2");
    die_typ_static(m, MSG_OD_STR, R::rax);
    m.label("bu_od2");
    m.e.mov_r(R::r15, mem(R::r14, 8));
    m.e.mov_r(R::r10, mem(R::r15, 8));
    m.e.lea_r_m(R::r11, Mem::disp(R::r15, 16));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "bu_od_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // 8A 不零扩展（D065 教训）
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0));
    // 首字节分档：<0x80 一字节；0x80–BF 非法；<0xE0 二字节；<0xF0 三字节；余四字节
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x80);
    m.jcc(Cc::B, "bu_od_1");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0xC0);
    m.jcc(Cc::B, "bu_od_bad");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0xE0);
    m.jcc(Cc::B, "bu_od_2");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0xF0);
    m.jcc(Cc::B, "bu_od_3");
    m.jmp("bu_od_4");
    m.label("bu_od_1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 1);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.jmp("bu_od_ok");
    m.label("bu_od_2");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 2);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 1));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), 0x1F);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 6);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 1));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 0x3F);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.jmp("bu_od_ok");
    m.label("bu_od_3");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 3);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 1));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 2));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), 0x0F);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 12);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 1));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 0x3F);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 6);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 2));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 0x3F);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.jmp("bu_od_ok");
    m.label("bu_od_4");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 4);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 1));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 2));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 3));
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rcx), 0xC0);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 0x80);
    m.jcc(Cc::Ne, "bu_od_bad");
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), 0x07);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 18);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 1));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 0x3F);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 12);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 2));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 0x3F);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 6);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_r8_rm8(R::rcx, mem(R::r11, 3));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 0x3F);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.label("bu_od_ok");
    m.e.mov_r(R::rdx, R::rax); // 载荷＝码点
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_od_bad");
    die_static(m, MSG_OD_ONE);

    // —— 排序（D108/D108b）：稳定插入排序（D048：稳定＋数按数值序＋混型 die 同文）；
    // 原地修改（追加/弹出同族——别名立见），返回 空。
    // 键形：`排序(数组, 键函数)`——键对每元素**恰一次**（rt_call 同步回调），
    // 键间比较同 rt_sort_cmp；稳定＝同键保出现先后（D048 的首个可观测形态）。
    // **强异常安全**：全部工作在副本（work＋keys）上完成，成功才整体写回；
    // 中途 die（键抛错／混型／空参与）时原数组保持调用前状态。
    // 帧槽（rt_builtin 的 96B 区）：[rbp-56]=实参 Val、[rbp-72]=返回值 Val、
    // [rbp-80]=work、[rbp-88]=keys、[rbp-96]=键函数 Val*、[rbp-104]=argc。
    // —— D109 保留（定点半偶）——
    // —— D130 断言：恒激活（无摘除旗——Python -O/Zig 构建模式两 footgun 均不取）；
    // 失败 die 可接住、码「断言失败」；消息参 1 或 2 参形——
    m.label("bu_as");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Ne, "bu_asn0");
    die_static(m, MSG_AS_ARGC_LO);
    m.label("bu_asn0");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Be, "bu_aschk");
    die_static(m, MSG_AS_ARGC_HI);
    m.label("bu_aschk");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BOOL as i8);
    m.jcc(Cc::Eq, "bu_asb");
    die_typ_static(m, MSG_AS_COND, R::rax);
    m.label("bu_asb");
    m.e.mov_r(R::rax, mem(R::r14, 8));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_astrue");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_asmsg");
    die_static(m, MSG_AS_PLAIN);
    m.label("bu_asmsg");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_asm2");
    die_typ_static(m, MSG_AS_MSGT, R::rax);
    m.label("bu_asm2");
    // 组装「原生运行时：断言失败：」＋消息（r12＝msg StrObj*；r13＝头——argc 已死）；
    // 装码＝「断言失败」（D107 站点序 setup→装码→call——漏装则接住 (e, 码) 的
    // 码读 ErrCode 野指针＝segfault，D130 当场实锤）
    m.e.mov_r(R::r12, mem(R::r14, -8));
    m.e.mov_r_imm32(R::rdi, AS_A.len() as i32);
    m.e.mov_r(R::r10, mem(R::r12, 8));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10);
    m.call("rt_str_new");
    m.e.mov_r(R::r13, R::rax); // 头（bytes）
    m.e.mov_r(R::r15, R::rax); // 游标
    emit_typ_piece(m, AS_A);
    m.e.mov_r(R::rdi, R::r15);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r12, 16));
    m.e.mov_r(R::rdx, mem(R::r12, 8));
    m.call("rt_memcpy");
    m.e.mov_r(R::rsi, mem(R::r12, 8));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsi), AS_A.len() as i32);
    m.e.mov_r(R::rdi, R::r13);
    emit_code(m, "断言失败");
    m.call("rt_die");
    m.label("bu_astrue");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");
    // —— D130 断言等：== 语义（ops::eq 同源——空参与 die 逐字、同 tag 容器
    // rt_deep_eq、余者 rt_scalar_eq、异 tag 恒不等）；失败 rt_die_ae 并印双值——
    m.label("bu_ae");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_aego");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::Eq, "bu_aego");
    // D288：argc < 2 → LO（VM builtins.rs 同判）；曾 test/jne 把 argc=1 误判 HI
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::B, "bu_aelo");
    die_static(m, MSG_AE_ARGC_HI);
    m.label("bu_aelo");
    die_static(m, MSG_AE_ARGC_LO);
    m.label("bu_aego");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::Ne, "bu_aecmp");
    m.e.mov_r(R::rax, mem(R::r14, -32));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_STR as i8);
    m.jcc(Cc::Eq, "bu_aecmp");
    die_typ_static(m, MSG_AE_MSGT, R::rax);
    m.label("bu_aecmp");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Eq, "bu_aenul");
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_NULL as i8);
    m.jcc(Cc::Eq, "bu_aenul");
    m.jmp("bu_aeeq");
    m.label("bu_aenul");
    die_static(m, MSG_NULLEQ);
    m.label("bu_aeeq");
    // 判等分派（ops::eq 同构）：同 tag 容器 → rt_deep_eq；任一为容器（异 tag）
    // → 恒不等（ops::eq `_ => Ok(false)`）；余者（含 INT×FLT 混型精确判等、
    // 函数/内置同一性）→ rt_scalar_eq 单点——曾同 tag 闸挡混型，2==2.0 假不等
    m.e.mov_r(R::rcx, mem(R::r14, 0));
    m.e.mov_r(R::r8, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_aecca");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_DICT as i8);
    m.jcc(Cc::Eq, "bu_aecca");
    m.jmp("bu_aesc");
    m.label("bu_aecca");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_aeccb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_DICT as i8);
    m.jcc(Cc::Eq, "bu_aeccb");
    m.jmp("bu_aene"); // 容器 vs 非容器 → 恒不等
    m.label("bu_aeccb");
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, OpRm::Reg(R::r8));
    m.jcc(Cc::Ne, "bu_aene"); // 异 tag 容器（数组 vs 字典）→ 恒不等
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::rsi, R::r14);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 16);
    m.call("rt_deep_eq");
    m.jmp("bu_aeok");
    m.label("bu_aesc");
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::rsi, R::r14);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 16);
    m.call("rt_scalar_eq");
    m.label("bu_aeok");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bu_astrue");
    // 不等 → rt_die_ae(rdi=&左, rsi=&右, rdx=msg|0)
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::rsi, R::r14);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 16);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::Ne, "bu_aedie");
    m.e.mov_r(R::rdx, mem(R::r14, -24));
    m.label("bu_aedie");
    m.call("rt_die_ae");
    m.label("bu_aene");
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 3);
    m.jcc(Cc::Ne, "bu_aene0");
    m.e.mov_r(R::rdx, mem(R::r14, -24));
    m.label("bu_aene0");
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::rsi, R::r14);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 16);
    m.call("rt_die_ae");
    m.label("bu_ke");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Eq, "bu_ke2");
    die_static(m, MSG_KE_ARGC);
    m.label("bu_ke2");
    // n：INT/BIG 收 i64（家规）；域 0..=1000
    // D113：第二实参在基址−16（寄存器槽随序号升高而地址下降）。曾读 +16——
    // 旧分配器把实参块放在全部临时槽之后，+16 恰落在末实参的临时槽上，假性成立。
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_ken1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_kenb");
    die_static(m, MSG_KE_NTYPE);
    m.label("bu_kenb");
    m.e.mov_r(R::rdi, mem(R::r14, -8));
    m.call("rt_big_to_i64"); // r11=值 rdx=ok
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Eq, "bu_ken2");
    die_static(m, MSG_KE_NDOM);
    m.label("bu_ken2");
    m.e.mov_r(R::r13, R::r11);
    m.jmp("bu_ken3");
    m.label("bu_ken1");
    m.e.mov_r(R::r13, mem(R::r14, -8));
    m.label("bu_ken3");
    // 域判（有符号 <0 或 >1000）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 0);
    m.jcc(Cc::S, "bu_kend");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r13), 1000);
    m.jcc(Cc::A, "bu_kend");
    m.jmp("bu_kenok");
    m.label("bu_kend");
    die_static(m, MSG_KE_NDOM);
    m.label("bu_kenok");
    // 第一参数分派
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FLT as i8);
    m.jcc(Cc::Eq, "bu_kef");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_kei");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_keb");
    die_typ_static(m, MSG_KE_TYPE, R::rax);
    m.label("bu_kef");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_fixed_flt");
    m.jmp("bu_keout");
    m.label("bu_kei");
    // INT：|i| → BIG（i64::MIN 用 big_neg 值语义）→ 串插点
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    // D116：neg 旗入帧槽——曾住 rdx 跨 rt_big_from_i64/rt_pow_bin/rt_big_mul/
    // rt_big_to_str，链上 helper 皆改写 rdx：负号全丢、保留(0,2) 反得 -0.00
    //（d116_keep_neg_native 围栏；「隐式寄存器存活不是契约」——D113 实参偏移同族）
    m.e.mov_r_imm64(R::rdx, 0); // neg
    m.e.mov_rm_r(mem(R::rbp, -72), R::rdx);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_big_norm");
    m.e.mov_r(R::rbx, R::rax); // BIG
    m.e.mov_r(R::rcx, mem(R::r14, 8)); // i
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0);
    m.jcc(Cc::Ge, "bu_kei2");
    m.e.mov_r_imm64(R::rdx, 1); // neg
    m.e.mov_rm_r(mem(R::rbp, -72), R::rdx);
    m.e.mov_r(R::rdi, R::rbx);
    m.call("rt_big_neg");
    m.e.mov_r(R::rbx, R::rax);
    m.label("bu_kei2");
    m.e.mov_r_imm32(R::rdi, 10);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_pow_bin"); // 10^n
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, R::rbx);
    m.call("rt_big_mul");
    m.e.mov_r(R::rdi, R::rax); // |x|×10^n
    m.call("rt_big_to_str");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r(R::rdx, mem(R::rbp, -72)); // neg（D116：帧槽重装——链上 helper 皆改写 rdx）
    m.call("rt_fixed_place");
    m.jmp("bu_keout");
    m.label("bu_keb");
    // BIG：sign<0 → neg 取幅值（neg 入帧槽——D116 同 bu_kei）
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.call("rt_big_norm");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r_imm64(R::rdx, 0); // neg
    m.e.mov_rm_r(mem(R::rbp, -72), R::rdx);
    m.e.mov_r(R::rax, mem(R::rbx, 0)); // BIG_SIGN
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bu_keb2");
    m.e.mov_r_imm64(R::rdx, 1); // neg
    m.e.mov_rm_r(mem(R::rbp, -72), R::rdx);
    m.e.mov_r(R::rdi, R::rbx);
    m.call("rt_big_neg");
    m.e.mov_r(R::rbx, R::rax);
    m.label("bu_keb2");
    m.e.mov_r_imm32(R::rdi, 10);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_pow_bin"); // 10^n
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, R::rbx);
    m.call("rt_big_mul");
    m.e.mov_r(R::rdi, R::rax); // |x|×10^n
    m.call("rt_big_to_str");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r(R::rdx, mem(R::rbp, -72)); // neg（D116：帧槽重装）
    m.call("rt_fixed_place");
    m.label("bu_keout");
    m.e.mov_r(R::rdx, R::rax); // payload
    m.e.mov_r_imm32(R::rax, TAG_STR as i32); // tag（D108b 约定：rax=tag rdx=payload）
    m.jmp("bu_done");
    // —— D109 取整（roundTiesToEven）——
    m.label("bu_rn");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "bu_rn2");
    die_static(m, MSG_RN_ARGC);
    m.label("bu_rn2");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FLT as i8);
    m.jcc(Cc::Eq, "bu_rnf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_INT as i8);
    m.jcc(Cc::Eq, "bu_rnid");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BIG as i8);
    m.jcc(Cc::Eq, "bu_rnid");
    die_typ_static(m, MSG_RN_TYPE, R::rax);
    m.label("bu_rnid");
    m.e.mov_r(R::rdx, mem(R::r14, 8)); // payload 原样
    m.jmp("bu_done");
    m.label("bu_rnf");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.call("rt_round_te"); // rax = 结果位形
                           // D114：结果恒整数表征（与 VM builtins::取整 同判）——|v| < 2^63 走 INT，
                           // 否则 rt_big_from_f64 精确转 BIG。曾恒返 TAG_FLT：类型名同为「数」故打印面
                           // 不显形，但 位与(取整(2.5),1) 原生 die「需要 64 位内的整数」、VM 得 0——
                           // 表征债（H4）。取整(-0.5) 亦由 -0.0 归为 INT 0。
    m.e.mov_r(R::r10, R::rax); // 位形暂存（r10 caller-saved，调用后不再用）
    m.e.movq_x_r(X::x0, R::r10);
    m.e.mov_r_imm64(R::r9, 0x43E0_0000_0000_0000); // 2^63
    m.e.movq_x_r(X::x1, R::r9);
    m.e.ucomisd(X::x0, X::x1);
    m.jcc(Cc::Ae, "bu_rnbig"); // v >= 2^63
    m.e.mov_r_imm64(R::r9, 0xC3E0_0000_0000_0000); // -2^63
    m.e.movq_x_r(X::x1, R::r9);
    m.e.ucomisd(X::x0, X::x1);
    m.jcc(Cc::B, "bu_rnbig"); // v < -2^63
    m.e.cvttsd2si(R::rax, X::x0);
    m.e.mov_r(R::rdx, R::rax); // payload
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("bu_done");
    m.label("bu_rnbig");
    m.e.mov_r(R::rdi, R::r10);
    m.call("rt_big_from_f64");
    m.e.mov_r(R::rdx, R::rax); // payload = BigObj*
    m.e.mov_r_imm32(R::rax, TAG_BIG as i32);
    m.jmp("bu_done");
    m.label("bu_st");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_st_argc0");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::A, "bu_st_argc3");
    m.e.mov_r(R::rax, mem(R::r14, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "bu_st1");
    die_typ_static(m, MSG_ST_A, R::rax);
    m.label("bu_st_argc0");
    die_static(m, MSG_ST_ARGC);
    m.label("bu_st_argc3");
    die_static(m, MSG_ST_ARGC3);
    m.label("bu_st1");
    m.e.mov_rm_r(mem(R::rbp, -104), R::r13); // argc（r13 随后改存 n）
                                             // argc==2：先校验第二参数是函数（args base 尚未被覆盖）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 2);
    m.jcc(Cc::Ne, "bu_st_nokey");
    // D113：第二实参在基址−16（原 +16 依赖旧分配器的临时槽邻接，见 保留 同注）
    m.e.mov_r(R::rax, mem(R::r14, -16));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_FN as i8);
    m.jcc(Cc::Eq, "bu_st_keyok");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_BUILTIN as i8);
    m.jcc(Cc::Eq, "bu_st_keyok");
    die_typ_static(m, MSG_ST_KEY, R::rax);
    m.label("bu_st_keyok");
    m.e.mov_r(R::rax, R::r14);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rax), 16);
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax); // 键函数 Val*（args 基址−16）
    m.label("bu_st_nokey");
    m.e.mov_r(R::rbx, mem(R::r14, 8)); // ArrObj*
    m.e.mov_rm_r(mem(R::rbp, -136), R::rbx); // 数组头指针（回调可能改元素块，写回按头更新）
    m.e.mov_r(R::r13, mem(R::rbx, ARR_LEN)); // n（argc 已消费）
    m.e.mov_r(R::r14, mem(R::rbx, ARR_ELEMS)); // 原元素基址（仅入口快照拷贝用）
                                               // work = alloc(n*16)，拷贝原元素（副本＝强保证的载体）
    m.e.mov_r(R::rdi, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "stw");
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("bu_st_cp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::r13);
    m.jcc(Cc::Ae, "bu_st_cpd");
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r9, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::rax);
    m.e.mov_r(R::r10, mem(R::rbp, -80));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_r(R::r11, mem(R::r9, 0));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bu_st_cp");
    m.label("bu_st_cpd");
    // —— 键形分支 ——
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rbp, -104), 2);
    m.jcc(Cc::Ne, "bu_st_nokey_sort");
    // D121：原元素基址入帧槽（argc 已消费）——新归并路径把 r14 用作 j 游标，
    // bu_st_write 需要的原元素基址不再靠寄存器存活（隐式存活不是契约——
    // d121 围栏 40K 案当场实锤：r14 残留 j=hi=n，写回写穿）
    m.e.mov_rm_r(mem(R::rbp, -104), R::r14);
    m.e.mov_r(R::rdi, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "stk");
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // keys 基址
    m.e.alu_r_rm(AluOp::Xor, R::r15, OpRm::Reg(R::r15)); // i = 0
    m.label("bu_st_kl");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r15), R::r13);
    m.jcc(Cc::Ae, "bu_st_ksort");
    // 实参 Val = work[i]
    m.e.mov_r(R::rax, mem(R::rbp, -80));
    m.e.mov_r(R::rcx, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r(R::rdx, mem(R::rax, 0));
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdx);
    m.e.mov_r(R::rdx, mem(R::rax, 8));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rdx);
    // rt_call(rdi=键 Val*, rsi=调用方 rbp, rdx=-56 args, rcx=1, r8=-72 dst)
    m.e.mov_r(R::rdi, mem(R::rbp, -96));
    m.e.mov_r(R::rsi, R::rbp);
    m.e.mov_r_imm32(R::rdx, -56);
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.mov_r_imm32(R::r8, -72);
    m.call("rt_call");
    // 返回值取 rax/rdx（闭包分支另写 dst 槽；内置分支不写 dst、直接交 rax/rdx——
    // D108b 实测：键为内置（如 长度）时 dst 槽不被写，读槽会拿到上一次的残值）
    m.e.mov_r(R::r8, R::rax);
    m.e.mov_r(R::r9, R::rdx);
    // keys[i] = 返回值
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::rax, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rax);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r8);
    m.e.mov_rm_r(mem(R::rcx, 8), R::r9);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bu_st_kl");
    m.label("bu_st_ksort");
    // 键排序：同步交换 keys 与 work（比较用 keys，载荷在 work）
    // D121：n>16 走「16 分块插入＋自底向上归并」（bum_k 族，死区）；n≤16 保持既有插入
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 16);
    m.jcc(Cc::A, "bum_kentry");
    m.e.mov_r_imm32(R::r15, 1);
    m.label("bu_st_ki");
    m.e.alu_rm_r(AluOp::Cmp, R::r15, R::r13);
    m.jcc(Cc::Ae, "bu_st_write");
    m.e.mov_r(R::r12, R::r15);
    m.label("bu_st_kj");
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Eq, "bu_st_knext");
    // &keys[j]（rt_sort_cmp 毁 rcx/r8–r11——交换前一律从栈槽重算）
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rsi, R::rcx);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rdi), 16);
    m.call("rt_sort_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Le, "bu_st_knext");
    // 交换 keys[j-1] ↔ keys[j]
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::r8, mem(R::rcx, -16));
    m.e.mov_r(R::r9, mem(R::rcx, -8));
    m.e.mov_r(R::r10, mem(R::rcx, 0));
    m.e.mov_r(R::r11, mem(R::rcx, 8));
    m.e.mov_rm_r(mem(R::rcx, -16), R::r10);
    m.e.mov_rm_r(mem(R::rcx, -8), R::r11);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r8);
    m.e.mov_rm_r(mem(R::rcx, 8), R::r9);
    // 交换 work[j-1] ↔ work[j]
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::r8, mem(R::rcx, -16));
    m.e.mov_r(R::r9, mem(R::rcx, -8));
    m.e.mov_r(R::r10, mem(R::rcx, 0));
    m.e.mov_r(R::r11, mem(R::rcx, 8));
    m.e.mov_rm_r(mem(R::rcx, -16), R::r10);
    m.e.mov_rm_r(mem(R::rcx, -8), R::r11);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r8);
    m.e.mov_rm_r(mem(R::rcx, 8), R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r12), 1);
    m.jmp("bu_st_kj");
    m.label("bu_st_knext");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bu_st_ki");
    // —— 无键形分支（同一副本策略）——
    m.label("bu_st_nokey_sort");
    // D121：n>16 走「16 分块插入＋自底向上归并」（bum_n 族，死区）；n≤16 保持既有插入
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), 16);
    m.jcc(Cc::A, "bum_nentry");
    m.e.mov_r_imm32(R::r15, 1);
    m.label("bu_st_i");
    m.e.alu_rm_r(AluOp::Cmp, R::r15, R::r13);
    m.jcc(Cc::Ae, "bu_st_write");
    m.e.mov_r(R::r12, R::r15);
    m.label("bu_st_j");
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Eq, "bu_st_next");
    // &work[j]（两步：shl＋add；rt_sort_cmp 毁 rcx）
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rsi, R::rcx);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rdi), 16);
    m.call("rt_sort_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Le, "bu_st_next");
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::r8, mem(R::rcx, -16));
    m.e.mov_r(R::r9, mem(R::rcx, -8));
    m.e.mov_r(R::r10, mem(R::rcx, 0));
    m.e.mov_r(R::r11, mem(R::rcx, 8));
    m.e.mov_rm_r(mem(R::rcx, -16), R::r10);
    m.e.mov_rm_r(mem(R::rcx, -8), R::r11);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r8);
    m.e.mov_rm_r(mem(R::rcx, 8), R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r12), 1);
    m.jmp("bu_st_j");
    m.label("bu_st_next");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bu_st_i");
    // —— 写回：成功路径唯一触碰原数组处——快照语义：把 ArrObj 的
    // 元素块/长度/容量直接换成已排序的 work（n×16）。回调重入改过原数组
    // （追加/截断/换块）也不再使用旧的缓存基址与长度，与树/VM 的
    //「先副本后整体替换」同判；空数组原样返回。
    m.label("bu_st_write");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bu_st_done");
    m.e.mov_r(R::rcx, mem(R::rbp, -136)); // ArrObj*
    m.e.mov_r(R::rax, mem(R::rbp, -80)); // work（已排序副本）
    m.e.mov_rm_r(mem(R::rcx, ARR_ELEMS), R::rax);
    m.e.mov_rm_r(mem(R::rcx, ARR_LEN), R::r13);
    m.e.mov_rm_r(mem(R::rcx, ARR_CAP), R::r13);
    m.label("bu_st_done");
    m.e.mov_r_imm32(R::rax, TAG_NULL as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("bu_done");

    // ==================== D121：n>16 排序——16 分块插入＋自底向上归并 ====================
    // 契约逐字不变：稳定＝「≤ 取左」（与插入的 order != Greater 即停同义）；比较仍走
    // rt_sort_cmp 单一事实源；强保证＝只动副本，bu_st_write 仍是唯一触碰原元素表之处。
    // 结构与宿主 sort_stable 同构：n>16 先按 16 分块稳定插入，再 width 自 16 倍增、
    // 每轮 src→dst 归并后整块拷回（结果恒在主数组——无轮换终态歧义）。
    // 标签族 bum_*（全字母后缀——D118 动态标签命名律）；bump 标签 stx/sty/stz。
    // 帧槽：-40 lo/blk、-64 mid/块 hi、-72 hi（求键已毕，rt_call dst 职责已结束）、
    // -112 auxw、-120 auxk（键形）、-128 width。rt_sort_cmp 保全 rbp/rbx/r12–r15，
    // clobber rax/rcx/rdx/rsi/rdi/r8–r11——循环活值住 r13(n)/r14(j)/r15(i)+rbx(暂存)，
    // 其余一律帧槽，交换/推进前从槽重算（D108 rcx 实锤房规）。
    // —— 键形入口（自 bu_st_ksort n>16 支；keys=[rbp-88] work=[rbp-80] n=r13）——
    m.label("bum_kentry");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // blk = 0
    m.label("bum_kblk");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Ae, "bum_kblk_done");
    // hi = min(blk+16, n) → [rbp-64]
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 16);
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Be, "bum_khi_a");
    m.e.mov_r(R::rax, R::r13);
    m.label("bum_khi_a");
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.mov_r(R::r15, mem(R::rbp, -40));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1); // i = blk+1
    m.label("bum_kii");
    m.e.alu_r_rm(AluOp::Cmp, R::r15, mem(R::rbp, -64));
    m.jcc(Cc::Ae, "bum_kblk_next");
    m.e.mov_r(R::r14, R::r15); // j = i
    m.label("bum_kjj");
    m.e.alu_r_rm(AluOp::Cmp, R::r14, mem(R::rbp, -40));
    m.jcc(Cc::Eq, "bum_knext"); // j == blk → 块内下界，稳定停
                                // rt_sort_cmp(&keys[j-1], &keys[j])（比较前一律从槽重算——D108 房规）
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rsi, R::rcx);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rdi), 16);
    m.call("rt_sort_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Le, "bum_knext");
    // 交换 keys[j-1] ↔ keys[j]
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::r8, mem(R::rcx, -16));
    m.e.mov_r(R::r9, mem(R::rcx, -8));
    m.e.mov_r(R::r10, mem(R::rcx, 0));
    m.e.mov_r(R::r11, mem(R::rcx, 8));
    m.e.mov_rm_r(mem(R::rcx, -16), R::r10);
    m.e.mov_rm_r(mem(R::rcx, -8), R::r11);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r8);
    m.e.mov_rm_r(mem(R::rcx, 8), R::r9);
    // 交换 work[j-1] ↔ work[j]
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::r8, mem(R::rcx, -16));
    m.e.mov_r(R::r9, mem(R::rcx, -8));
    m.e.mov_r(R::r10, mem(R::rcx, 0));
    m.e.mov_r(R::r11, mem(R::rcx, 8));
    m.e.mov_rm_r(mem(R::rcx, -16), R::r10);
    m.e.mov_rm_r(mem(R::rcx, -8), R::r11);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r8);
    m.e.mov_rm_r(mem(R::rcx, 8), R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r14), 1);
    m.jmp("bum_kjj");
    m.label("bum_knext");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bum_kii");
    m.label("bum_kblk_next");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -40), 16);
    m.jmp("bum_kblk");
    m.label("bum_kblk_done");
    // ② 归并：auxw/auxk 各 n×16；width 自 16 倍增，每轮归并进 aux 后整块拷回
    m.e.mov_r(R::rdi, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "stx");
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax); // auxw
    m.e.mov_r(R::rdi, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "sty");
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax); // auxk
    m.e.mov_r_imm32(R::rax, 16);
    m.e.mov_rm_r(mem(R::rbp, -128), R::rax); // width = 16
    m.label("bum_kmg");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // lo = 0
    m.label("bum_kmg_seg");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Ae, "bum_kround");
    // mid = min(lo+width, n) → [rbp-64]
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -128));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Be, "bum_kmid_a");
    m.e.mov_r(R::rax, R::r13);
    m.label("bum_kmid_a");
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    // hi = min(mid+width, n) → [rbp-72]
    m.e.mov_r(R::rax, mem(R::rbp, -64));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -128));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Be, "bum_khi_b");
    m.e.mov_r(R::rax, R::r13);
    m.label("bum_khi_b");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.mov_r(R::r15, mem(R::rbp, -40)); // i = lo
    m.e.mov_r(R::r14, mem(R::rbp, -64)); // j = mid
    m.label("bum_kmg_loop");
    m.e.alu_r_rm(AluOp::Cmp, R::r15, mem(R::rbp, -64));
    m.jcc(Cc::Ae, "bum_kmg_tail");
    m.e.alu_r_rm(AluOp::Cmp, R::r14, mem(R::rbp, -72));
    m.jcc(Cc::Ae, "bum_kmg_tail");
    // rt_sort_cmp(&keys[i], &keys[j])
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rsi, R::rcx);
    m.call("rt_sort_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Gt, "bum_kmg_r");
    // 取左（k = i+j-mid；auxk[k]←keys[i]、auxw[k]←work[i]；i+=1）
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -120));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bum_kmg_loop");
    m.label("bum_kmg_r");
    // 取右（auxk[k]←keys[j]、auxw[k]←work[j]；j+=1）
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -120));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 1);
    m.jmp("bum_kmg_loop");
    m.label("bum_kmg_tail");
    // i 侧剩余（j 已停在 hi）
    m.e.alu_r_rm(AluOp::Cmp, R::r15, mem(R::rbp, -64));
    m.jcc(Cc::Ae, "bum_kmg_tail2");
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -120));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bum_kmg_tail");
    m.label("bum_kmg_tail2");
    // j 侧剩余（i 已停在 mid）
    m.e.alu_r_rm(AluOp::Cmp, R::r14, mem(R::rbp, -72));
    m.jcc(Cc::Ae, "bum_kmg_segn");
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -120));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -88));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 1);
    m.jmp("bum_kmg_tail2");
    m.label("bum_kmg_segn");
    m.e.mov_r(R::rax, mem(R::rbp, -72));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // lo = hi
    m.jmp("bum_kmg_seg");
    m.label("bum_kround");
    // 拷回：auxw→work、auxk→keys（结果恒在主数组——与宿主 sort_stable 同构）
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("bum_kcpw");
    m.e.alu_rm_r(AluOp::Cmp, R::r8, R::r13);
    m.jcc(Cc::Ae, "bum_kcpw_done");
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r9, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::rax);
    m.e.mov_r(R::r10, mem(R::rbp, -80));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_r(R::r11, mem(R::r9, 0));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bum_kcpw");
    m.label("bum_kcpw_done");
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("bum_kcpk");
    m.e.alu_rm_r(AluOp::Cmp, R::r8, R::r13);
    m.jcc(Cc::Ae, "bum_kround2");
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r9, mem(R::rbp, -120));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::rax);
    m.e.mov_r(R::r10, mem(R::rbp, -88));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_r(R::r11, mem(R::r9, 0));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bum_kcpk");
    m.label("bum_kround2");
    m.e.shl_rm_imm8(mem(R::rbp, -128), 1); // width *= 2
    m.e.alu_rm_r(AluOp::Cmp, mem(R::rbp, -128), R::r13);
    m.jcc(Cc::B, "bum_kmg"); // width < n → 下一轮
    m.e.mov_r(R::r14, mem(R::rbp, -104)); // r14 ← 原元素基址（写回契约）
    m.jmp("bu_st_write");

    // —— 无键形入口（自 bu_st_nokey_sort n>16 支；work=[rbp-80] n=r13）——
    m.label("bum_nentry");
    m.e.mov_rm_r(mem(R::rbp, -104), R::r14); // 原元素基址入槽（r14 改役 j 游标）
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // blk = 0
    m.label("bum_nblk");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Ae, "bum_nblk_done");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 16);
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Be, "bum_nhi_a");
    m.e.mov_r(R::rax, R::r13);
    m.label("bum_nhi_a");
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.mov_r(R::r15, mem(R::rbp, -40));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1); // i = blk+1
    m.label("bum_nii");
    m.e.alu_r_rm(AluOp::Cmp, R::r15, mem(R::rbp, -64));
    m.jcc(Cc::Ae, "bum_nblk_next");
    m.e.mov_r(R::r14, R::r15); // j = i
    m.label("bum_njj");
    m.e.alu_r_rm(AluOp::Cmp, R::r14, mem(R::rbp, -40));
    m.jcc(Cc::Eq, "bum_nnext");
    // rt_sort_cmp(&work[j-1], &work[j])
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rsi, R::rcx);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rdi), 16);
    m.call("rt_sort_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Le, "bum_nnext");
    // 交换 work[j-1] ↔ work[j]
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::r8, mem(R::rcx, -16));
    m.e.mov_r(R::r9, mem(R::rcx, -8));
    m.e.mov_r(R::r10, mem(R::rcx, 0));
    m.e.mov_r(R::r11, mem(R::rcx, 8));
    m.e.mov_rm_r(mem(R::rcx, -16), R::r10);
    m.e.mov_rm_r(mem(R::rcx, -8), R::r11);
    m.e.mov_rm_r(mem(R::rcx, 0), R::r8);
    m.e.mov_rm_r(mem(R::rcx, 8), R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r14), 1);
    m.jmp("bum_njj");
    m.label("bum_nnext");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bum_nii");
    m.label("bum_nblk_next");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -40), 16);
    m.jmp("bum_nblk");
    m.label("bum_nblk_done");
    // 归并：auxw n×16（单数组——无键形只移动 work）
    m.e.mov_r(R::rdi, R::r13);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    bump_block(m, "stz");
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax);
    m.e.mov_r_imm32(R::rax, 16);
    m.e.mov_rm_r(mem(R::rbp, -128), R::rax); // width = 16
    m.label("bum_nmg");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // lo = 0
    m.label("bum_nmg_seg");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Ae, "bum_nround");
    m.e.mov_r(R::rax, mem(R::rbp, -40));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -128));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Be, "bum_nmid_a");
    m.e.mov_r(R::rax, R::r13);
    m.label("bum_nmid_a");
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.mov_r(R::rax, mem(R::rbp, -64));
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -128));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::r13);
    m.jcc(Cc::Be, "bum_nhi_b");
    m.e.mov_r(R::rax, R::r13);
    m.label("bum_nhi_b");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.mov_r(R::r15, mem(R::rbp, -40)); // i = lo
    m.e.mov_r(R::r14, mem(R::rbp, -64)); // j = mid
    m.label("bum_nmg_loop");
    m.e.alu_r_rm(AluOp::Cmp, R::r15, mem(R::rbp, -64));
    m.jcc(Cc::Ae, "bum_nmg_tail");
    m.e.alu_r_rm(AluOp::Cmp, R::r14, mem(R::rbp, -72));
    m.jcc(Cc::Ae, "bum_nmg_tail");
    // rt_sort_cmp(&work[i], &work[j])
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rdi, R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r9);
    m.e.mov_r(R::rsi, R::rcx);
    m.call("rt_sort_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Gt, "bum_nmg_r");
    // 取左（auxw[k]←work[i]；i+=1）
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bum_nmg_loop");
    m.label("bum_nmg_r");
    // 取右（auxw[k]←work[j]；j+=1）
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 1);
    m.jmp("bum_nmg_loop");
    m.label("bum_nmg_tail");
    m.e.alu_r_rm(AluOp::Cmp, R::r15, mem(R::rbp, -64));
    m.jcc(Cc::Ae, "bum_nmg_tail2");
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.jmp("bum_nmg_tail");
    m.label("bum_nmg_tail2");
    m.e.alu_r_rm(AluOp::Cmp, R::r14, mem(R::rbp, -72));
    m.jcc(Cc::Ae, "bum_nmg_segn");
    m.e.mov_r(R::r10, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r14);
    m.e.alu_r_rm(AluOp::Sub, R::r10, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 4);
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r(R::r8, mem(R::rbp, -80));
    m.e.mov_r(R::r9, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r8), R::r9);
    m.e.mov_r(R::r11, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::rcx, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::rcx, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 1);
    m.jmp("bum_nmg_tail2");
    m.label("bum_nmg_segn");
    m.e.mov_r(R::rax, mem(R::rbp, -72));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // lo = hi
    m.jmp("bum_nmg_seg");
    m.label("bum_nround");
    // 拷回：auxw→work
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.label("bum_ncpw");
    m.e.alu_rm_r(AluOp::Cmp, R::r8, R::r13);
    m.jcc(Cc::Ae, "bum_nround2");
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r9, mem(R::rbp, -112));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::rax);
    m.e.mov_r(R::r10, mem(R::rbp, -80));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_r(R::r11, mem(R::r9, 0));
    m.e.mov_rm_r(mem(R::r10, 0), R::r11);
    m.e.mov_r(R::r11, mem(R::r9, 8));
    m.e.mov_rm_r(mem(R::r10, 8), R::r11);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("bum_ncpw");
    m.label("bum_nround2");
    m.e.shl_rm_imm8(mem(R::rbp, -128), 1); // width *= 2
    m.e.alu_rm_r(AluOp::Cmp, mem(R::rbp, -128), R::r13);
    m.jcc(Cc::B, "bum_nmg"); // width < n → 下一轮
    m.e.mov_r(R::r14, mem(R::rbp, -104)); // r14 ← 原元素基址（写回契约）
    m.jmp("bu_st_write");

    m.label("bu_done");

    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 128); // D213：96→128（帧同步）
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// 深相等（契约第 6 条；D397 起与 VM `ops::deep_eq` 同构的**迭代机**——曾为递归＋
/// 挂在机器栈的祖先链：共享菱形 DAG 指数展开（28 层 VM 0.02 s、原生 15 s 未竟），且
/// 先下潜后判同级标量，`[深1002链,1]==[深1002链',2]` VM 得假而原生报「比较过深」）：
/// rt_deep_eq(rdi/rsi=两容器 Val*) → rax=0/1 —— cgen 入口（调用方已证同 tag）。
///   VM 语义逐条同：①别名指针即等；②全局「已访对」集合——每对容器至多展开一次
///   （共享菱形 DAG 线性；环对视作等——D102）；③显式栈后进先出：弹出一条后走完
///   其全部元素对（标量即判、同类容器对只入栈），首个不等即返回假——栈中更深的
///   待办不再弹出；④弹出深度 ≥ 1000 的条目才报「比较过深」（D102）。
///   栈（24B/项：e,f,深度）与已访表（开放寻址、16B/槽：pa,pf，空槽＝0,0；已访数过半
///   即倍增重散）从 bump 堆分配，例程退出时把 bump 指针回滚到入口值——临时内存整体
///   归还（期间 rt_scalar_eq 为 BIG 混比分配的临时 BigObj 同归）。运行时首个「作用域
///   bump 块」：安全前提＝块内被调（rt_scalar_eq／rt_streq／rt_big_cmp／rt_big_from_*／
///   rt_memcpy）不做任何被外部引用的持久分配；字符串快臂的 HotPtr／HotEnd 记账在
///   回滚后自洽（回滚前 Bump==HotEnd 则回滚后亦然）。
///   哈希（x86／A64 同式）：h=((pa>>4)·K1)⊕((pf>>4)·K2)；h^=h>>29；idx=h∧mask。
/// rt_scalar_eq(rdi, rsi) —— ops::eq 标量臂：空 参与即 die（D037 全文）；整浮精确判等
///   （下界含 −2^63，与 cmp_i64_float 同判）；文字 rt_streq；函数/内置按同一性
///   （会改写 r12／r13——调用方不得跨调用持活值）
fn emit_deep_eq(m: &mut Em) {
    // 帧槽（rbp 负偏移；状态一律落槽——rt_scalar_eq 改写 r12／r13）：
    //   -48 S 基址｜-56 sp｜-64 cap_s｜-72 H 基址｜-80 掩码｜-88 已访数｜-96 入口 bump｜
    //   -104 ev｜-112 fv｜-120 depth｜-128 ea 游标｜-136 eb 游标｜-144 剩余 n｜-152 键｜
    //   -160 j｜-168 新 H｜-176 lenB｜-184 新 S｜-192 a｜-200 b｜-208 eb 基址（字典）
    // —— ops::eq 入口（「含」等外调）：同类容器 → rt_deep_eq（深度 0、全新已访集——与 VM
    //    `eq` 对每个元素各起一次 deep_eq 同判）；余 → rt_scalar_eq（尾跳）——
    m.label("rt_val_eq");
    m.e.mov_r(R::rax, mem(R::rdi, 0));
    m.e.mov_r(R::rcx, mem(R::rsi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Ne, "ve_na");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_ARR as i8);
    m.jcc(Cc::Ne, "ve_scalar");
    m.jmp("rt_deep_eq");
    m.label("ve_na");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Ne, "ve_scalar");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_DICT as i8);
    m.jcc(Cc::Ne, "ve_scalar");
    m.jmp("rt_deep_eq");
    m.label("ve_scalar");
    m.jmp("rt_scalar_eq");
    m.label("rt_deep_eq");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.push_r(R::rbx);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 232);
    m.e.mov_rm_r(mem(R::rbp, -192), R::rdi); // a
    m.e.mov_rm_r(mem(R::rbp, -200), R::rsi); // b
    // —— 入口 bump 存槽（退出回滚）——须先于别名短路：别名径直达 dq_true→dq_ret，
    //    同样要回写 Bump（先跳则 dq_ret 把未初始化的栈槽当入口值写回）——
    m.mov_r_sym(R::rax, DataSym::Bump);
    m.e.mov_r(R::rax, mem(R::rax, 0));
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax);
    m.e.mov_r(R::rax, mem(R::rdi, 8));
    m.e.mov_r(R::rcx, mem(R::rsi, 8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Eq, "dq_true"); // 别名指针即等（VM container_ptr 首查）
    // —— 栈 S：64 项 × 24B ——
    m.e.mov_r_imm32(R::rdi, 64 * 24);
    bump_block(m, "dqs");
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.mov_r_imm32(R::rax, 64);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // sp=0
    // —— 已访表 H：256 槽 × 16B，清零 ——
    m.e.mov_r_imm32(R::rdi, 256 * 16);
    bump_block(m, "dqh");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r_imm32(R::rcx, 256 * 2);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.label("dq_zl");
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jcc(Cc::Ne, "dq_zl");
    m.e.mov_r_imm32(R::rax, 255);
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax); // 掩码
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // 已访数 0
    // —— 顶层对入集合、入栈（深度 0）——
    m.e.mov_r(R::rdi, mem(R::rbp, -192));
    m.e.mov_r(R::rax, mem(R::rdi, 8));
    m.e.mov_r(R::rsi, mem(R::rbp, -200));
    m.e.mov_r(R::rcx, mem(R::rsi, 8));
    m.call("dq_hins");
    m.e.mov_r(R::rdi, mem(R::rbp, -192));
    m.e.mov_r(R::rsi, mem(R::rbp, -200));
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.call("dq_push");
    // —— 主循环：弹出 → 深度护栏 → 走完其元素对 ——
    m.label("dq_loop");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbp, -56), 0);
    m.jcc(Cc::Eq, "dq_true");
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -56), 1);
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_r(R::rcx, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 3);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rax, 0));
    m.e.mov_rm_r(mem(R::rbp, -104), R::rcx); // ev
    m.e.mov_r(R::rcx, mem(R::rax, 8));
    m.e.mov_rm_r(mem(R::rbp, -112), R::rcx); // fv
    m.e.mov_r(R::rcx, mem(R::rax, 16));
    m.e.mov_rm_r(mem(R::rbp, -120), R::rcx); // depth
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), DEEPCYCLE_MAX as i32);
    m.jcc(Cc::Lt, "dq_go");
    die_static(m, MSG_DEEPCYCLE);
    m.label("dq_go");
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::rax, mem(R::rax, 0)); // ev 为 Val*——判其标签字段（曾误把指针本身比 TAG_ARR）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Eq, "dq_arr");
    // —— 字典：与序无关（a 的每个键在 b 中找同键条目，键 rt_streq）——
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::rax, mem(R::rax, 8)); // pa
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.mov_r(R::rcx, mem(R::rcx, 8)); // pb
    m.e.mov_r(R::rdx, mem(R::rax, DICT_LEN));
    m.e.mov_r(R::r8, mem(R::rcx, DICT_LEN));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::r8);
    m.jcc(Cc::Ne, "dq_false");
    m.e.mov_rm_r(mem(R::rbp, -144), R::rdx); // n
    m.e.mov_rm_r(mem(R::rbp, -176), R::r8); // lenB
    m.e.mov_r(R::rdx, mem(R::rax, DICT_ENTRIES));
    m.e.mov_rm_r(mem(R::rbp, -128), R::rdx); // ea
    m.e.mov_r(R::rdx, mem(R::rcx, DICT_ENTRIES));
    m.e.mov_rm_r(mem(R::rbp, -208), R::rdx); // eb 基址
    m.label("dq_dlp");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbp, -144), 0);
    m.jcc(Cc::Eq, "dq_next");
    m.e.mov_r(R::rax, mem(R::rbp, -128));
    m.e.mov_r(R::rcx, mem(R::rax, ENT_KEY));
    m.e.mov_rm_r(mem(R::rbp, -152), R::rcx); // 键
    m.e.mov_r(R::rcx, mem(R::rbp, -208));
    m.e.mov_rm_r(mem(R::rbp, -136), R::rcx); // eb 游标
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -160), R::rax); // j=0
    m.label("dq_din");
    m.e.mov_r(R::rcx, mem(R::rbp, -160));
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, mem(R::rbp, -176));
    m.jcc(Cc::Ae, "dq_false"); // 缺键
    m.e.mov_r(R::r11, mem(R::rbp, -136));
    m.e.mov_r(R::rdi, mem(R::r11, ENT_KEY));
    m.e.mov_r(R::rsi, mem(R::rbp, -152));
    m.call("rt_streq");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "dq_dfound");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -136), ENT_SIZE as i8);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -160), 1);
    m.jmp("dq_din");
    m.label("dq_dfound");
    m.e.mov_r(R::rdi, mem(R::rbp, -128));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), ENT_TAG as i8);
    m.e.mov_r(R::rsi, mem(R::rbp, -136));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), ENT_TAG as i8);
    m.e.mov_r(R::rdx, mem(R::rbp, -120));
    m.call("dq_pair");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "dq_false");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -128), ENT_SIZE as i8);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -144), 1);
    m.jmp("dq_dlp");
    // —— 数组：逐元素对 ——
    m.label("dq_arr");
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r(R::rax, mem(R::rax, 8)); // pa
    m.e.mov_r(R::rcx, mem(R::rbp, -112));
    m.e.mov_r(R::rcx, mem(R::rcx, 8)); // pb
    m.e.mov_r(R::rdx, mem(R::rax, ARR_LEN));
    m.e.mov_r(R::r8, mem(R::rcx, ARR_LEN));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::r8);
    m.jcc(Cc::Ne, "dq_false");
    m.e.mov_rm_r(mem(R::rbp, -144), R::rdx); // n
    m.e.mov_r(R::rdx, mem(R::rax, ARR_ELEMS));
    m.e.mov_rm_r(mem(R::rbp, -128), R::rdx); // ea
    m.e.mov_r(R::rdx, mem(R::rcx, ARR_ELEMS));
    m.e.mov_rm_r(mem(R::rbp, -136), R::rdx); // eb
    m.label("dq_alp");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbp, -144), 0);
    m.jcc(Cc::Eq, "dq_next");
    m.e.mov_r(R::rdi, mem(R::rbp, -128));
    m.e.mov_r(R::rsi, mem(R::rbp, -136));
    m.e.mov_r(R::rdx, mem(R::rbp, -120));
    m.call("dq_pair");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "dq_false");
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -128), 16);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -136), 16);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -144), 1);
    m.jmp("dq_alp");
    m.label("dq_next");
    m.jmp("dq_loop");
    // —— 出口：回滚 bump（临时栈与已访表整体归还）——
    m.label("dq_true");
    m.e.mov_r_imm32(R::rax, 1);
    m.jmp("dq_ret");
    m.label("dq_false");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.label("dq_ret");
    m.mov_r_sym(R::rcx, DataSym::Bump);
    m.e.mov_r(R::rdx, mem(R::rbp, -96));
    m.e.mov_rm_r(mem(R::rcx, 0), R::rdx);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 232);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
    // —— 元素对（VM pair_step）：rdi=e、rsi=f、rdx=深度 → rax=1 继续／0 不等 ——
    //    同类容器：同引用即等；否则未访则入栈（深度＋1）。非同类容器对＝标量判等（尾跳）。
    m.label("dq_pair");
    m.e.mov_r(R::rax, mem(R::rdi, 0));
    m.e.mov_r(R::rcx, mem(R::rsi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_ARR as i8);
    m.jcc(Cc::Ne, "dp_na");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_ARR as i8);
    m.jcc(Cc::Ne, "dp_scalar");
    m.jmp("dp_cont");
    m.label("dp_na");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), TAG_DICT as i8);
    m.jcc(Cc::Ne, "dp_scalar");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_DICT as i8);
    m.jcc(Cc::Ne, "dp_scalar");
    m.label("dp_cont");
    m.e.mov_r(R::rax, mem(R::rdi, 8));
    m.e.mov_r(R::rcx, mem(R::rsi, 8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Ne, "dp_ins");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret(); // 别名即等
    m.label("dp_ins");
    m.e.push_r(R::rdi);
    m.e.push_r(R::rsi);
    m.e.push_r(R::rdx);
    m.call("dq_hins"); // ZF=1 新插入；ZF=0 已访（不再入栈）
    m.jcc(Cc::Ne, "dp_seen");
    m.e.pop_r(R::rdx);
    m.e.pop_r(R::rsi);
    m.e.pop_r(R::rdi);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1); // 子对深度＝本对＋1（VM pair_step 同）
    m.jmp("dq_push"); // 尾跳：dq_push 的 rax=1 即「继续」
    m.label("dp_seen");
    m.e.pop_r(R::rdx);
    m.e.pop_r(R::rsi);
    m.e.pop_r(R::rdi);
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
    m.label("dp_scalar");
    m.jmp("rt_scalar_eq"); // 尾跳（无帧——返回值即判等结果）
    // —— 入栈：rdi=e、rsi=f、rdx=深度 → rax=1；满则倍增（新表拷旧）——
    m.label("dq_push");
    m.e.push_r(R::rdi);
    m.e.push_r(R::rsi);
    m.e.push_r(R::rdx);
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.alu_r_rm(AluOp::Cmp, R::rax, mem(R::rbp, -64));
    m.jcc(Cc::B, "dp_got");
    m.e.mov_r(R::rax, mem(R::rbp, -64));
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.mov_r(R::rcx, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 3);
    m.e.mov_r(R::rdi, R::rax);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rcx);
    bump_block(m, "dqg");
    m.e.mov_rm_r(mem(R::rbp, -184), R::rax);
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -48));
    m.e.mov_r(R::rdx, mem(R::rbp, -56));
    m.e.mov_r(R::rcx, R::rdx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 4);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 3);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rcx);
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -184));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.label("dp_got");
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_r(R::rcx, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 3);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rsp, 16));
    m.e.mov_rm_r(mem(R::rax, 0), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rsp, 8));
    m.e.mov_rm_r(mem(R::rax, 8), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rsp, 0));
    m.e.mov_rm_r(mem(R::rax, 16), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -56), 1);
    m.e.pop_r(R::rdx);
    m.e.pop_r(R::rsi);
    m.e.pop_r(R::rdi);
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
    // —— 已访对插入：rax=pa、rcx=pf → ZF=1 新插入／ZF=0 已在；过半即倍增 ——
    m.label("dq_hins");
    m.e.push_r(R::rax);
    m.e.push_r(R::rcx);
    m.e.push_r(R::rax); // 对齐垫（[rsp+16]=pa、[rsp+8]=pf）
    m.e.mov_r_imm64(R::r10, DQ_K1);
    m.e.mov_r(R::rax, mem(R::rsp, 16));
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r10));
    m.e.mov_r_imm64(R::r10, DQ_K2);
    m.e.mov_r(R::rcx, mem(R::rsp, 8));
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 4);
    m.e.imul_r_rm(R::rcx, OpRm::Reg(R::r10));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rcx));
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 29);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rcx));
    m.e.alu_r_rm(AluOp::And, R::rax, mem(R::rbp, -80));
    m.e.mov_r(R::rdx, R::rax); // idx
    m.label("hi_probe");
    m.e.mov_r(R::r11, mem(R::rbp, -72));
    m.e.mov_r(R::rax, R::rdx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::rax);
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r11, 0), 0);
    m.jcc(Cc::Ne, "hi_chk");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r11, 8), 0);
    m.jcc(Cc::Ne, "hi_chk");
    m.e.mov_r(R::rcx, mem(R::rsp, 16));
    m.e.mov_rm_r(mem(R::r11, 0), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rsp, 8));
    m.e.mov_rm_r(mem(R::r11, 8), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -88), 1);
    m.e.mov_r(R::rax, mem(R::rbp, -88));
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Be, "hi_new");
    m.call("dq_hgrow");
    m.label("hi_new");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 24);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.ret(); // ZF=1
    m.label("hi_chk");
    m.e.mov_r(R::rcx, mem(R::rsp, 16));
    m.e.alu_rm_r(AluOp::Cmp, mem(R::r11, 0), R::rcx);
    m.jcc(Cc::Ne, "hi_next");
    m.e.mov_r(R::rcx, mem(R::rsp, 8));
    m.e.alu_rm_r(AluOp::Cmp, mem(R::r11, 8), R::rcx);
    m.jcc(Cc::Ne, "hi_next");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 24);
    m.e.mov_r_imm32(R::rax, 1);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.ret(); // ZF=0
    m.label("hi_next");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1);
    m.e.alu_r_rm(AluOp::And, R::rdx, mem(R::rbp, -80));
    m.jmp("hi_probe");
    // —— 已访表倍增：新表清零 → 旧表逐槽重散 → 换基址与掩码 ——
    m.label("dq_hgrow");
    m.e.mov_r(R::rax, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.mov_r(R::rdi, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 4);
    m.e.push_r(R::rdi); // 暂存字节数（新槽数×16）
    bump_block(m, "dqhg");
    m.e.mov_rm_r(mem(R::rbp, -168), R::rax);
    m.e.mov_r(R::rdi, mem(R::rsp, 0));
    m.e.shr_rm_imm8(OpRm::Reg(R::rdi), 3); // 新槽数×2＝qword 数
    m.e.mov_r(R::rcx, R::rdi);
    m.e.mov_r(R::rdi, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.label("hg_zl");
    m.e.mov_rm_r(mem(R::rdi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jcc(Cc::Ne, "hg_zl");
    m.e.mov_r(R::rax, mem(R::rsp, 0));
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 4); // 新槽数
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax); // 新掩码
    m.e.mov_r(R::r8, mem(R::rbp, -72)); // 旧表
    m.e.mov_r(R::r9, mem(R::rsp, 0));
    m.e.shr_rm_imm8(OpRm::Reg(R::r9), 5); // 旧槽数＝字节/32
    m.label("hg_lp");
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "hg_done");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r8, 0), 0);
    m.jcc(Cc::Ne, "hg_ins");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r8, 8), 0);
    m.jcc(Cc::Ne, "hg_ins");
    m.jmp("hg_adv");
    m.label("hg_ins");
    m.e.mov_r_imm64(R::r10, DQ_K1);
    m.e.mov_r(R::rax, mem(R::r8, 0));
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r10));
    m.e.mov_r_imm64(R::r10, DQ_K2);
    m.e.mov_r(R::rcx, mem(R::r8, 8));
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 4);
    m.e.imul_r_rm(R::rcx, OpRm::Reg(R::r10));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rcx));
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 29);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rcx));
    m.e.alu_r_rm(AluOp::And, R::rax, mem(R::rbp, -80));
    m.e.mov_r(R::rdx, R::rax);
    m.label("hg_probe");
    m.e.mov_r(R::r11, mem(R::rbp, -168));
    m.e.mov_r(R::rax, R::rdx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 4);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::rax);
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r11, 0), 0);
    m.jcc(Cc::Ne, "hg_next");
    m.e.mov_r(R::rax, mem(R::r8, 0));
    m.e.mov_rm_r(mem(R::r11, 0), R::rax);
    m.e.mov_r(R::rax, mem(R::r8, 8));
    m.e.mov_rm_r(mem(R::r11, 8), R::rax);
    m.jmp("hg_adv");
    m.label("hg_next");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 1);
    m.e.alu_r_rm(AluOp::And, R::rdx, mem(R::rbp, -80));
    m.jmp("hg_probe");
    m.label("hg_adv");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 16);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.jmp("hg_lp");
    m.label("hg_done");
    m.e.mov_r(R::rax, mem(R::rbp, -168));
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.pop_r(R::rax);
    m.e.ret();
    // —— 标量判等（ops::eq 非容器臂）——
    m.label("rt_scalar_eq");
    m.e.mov_r(R::rcx, mem(R::rdi, 0)); // e.tag
    m.e.mov_r(R::r8, mem(R::rsi, 0)); // f.tag
                                      // D037：空 参与即 die（ops::eq 首臂——含 空==空）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_NULL as i8);
    m.jcc(Cc::Eq, "sq_null");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_NULL as i8);
    m.jcc(Cc::Eq, "sq_null");
    // INT×INT（与 sq_pay 合流：载荷直比）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_INT as i8);
    m.jcc(Cc::Ne, "sq_nii");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_INT as i8);
    m.jcc(Cc::Eq, "sq_pay");
    m.label("sq_nii");
    // M5b：BIG 组合（BIG×BIG / BIG×INT 双向现转；BIG×FLT → rt_big_from_f64
    // 精确组合——ops int_eq_f64 同形：非整值/域外恒不等）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_BIG as i8);
    m.jcc(Cc::Eq, "sq_bg2");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_BIG as i8);
    m.jcc(Cc::Ne, "sq_nbig");
    m.label("sq_bg2");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_BIG as i8);
    m.jcc(Cc::Eq, "sq_bga");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_FLT as i8);
    m.jcc(Cc::Eq, "sq_bfe");
    m.e.mov_r(R::rdi, mem(R::rdi, 8));
    m.call("rt_big_from_i64");
    m.e.mov_r(R::r12, R::rax);
    m.jmp("sq_bgb");
    m.label("sq_bfe"); // e=FLT（f 必为 BIG——进入条件保证）
    m.e.mov_r(R::rdi, mem(R::rdi, 8));
    m.call("rt_big_from_f64");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "sq_zero");
    m.e.mov_r(R::r12, R::rax);
    m.e.mov_r(R::r13, mem(R::rsi, 8));
    m.jmp("sq_bgd");
    m.label("sq_bga");
    m.e.mov_r(R::r12, mem(R::rdi, 8));
    m.label("sq_bgb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_BIG as i8);
    m.jcc(Cc::Eq, "sq_bgc");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_FLT as i8);
    m.jcc(Cc::Eq, "sq_bff");
    m.e.mov_r(R::rdi, mem(R::rsi, 8));
    m.call("rt_big_from_i64");
    m.e.mov_r(R::r13, R::rax);
    m.jmp("sq_bgd");
    m.label("sq_bff"); // f=FLT（e 必为 BIG）
    m.e.mov_r(R::rdi, mem(R::rsi, 8));
    m.call("rt_big_from_f64");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "sq_zero");
    m.e.mov_r(R::r13, R::rax);
    m.e.mov_r(R::r12, mem(R::rdi, 8));
    m.jmp("sq_bgd");
    m.label("sq_bgc");
    m.e.mov_r(R::r13, mem(R::rsi, 8));
    m.label("sq_bgd");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_big_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.e.mov_r_imm32(R::rax, 0);
    m.jcc(Cc::Ne, "sq_bgout");
    m.e.mov_r_imm32(R::rax, 1);
    m.label("sq_bgout");
    m.e.ret();
    m.label("sq_nbig");
    // STR×STR
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_STR as i8);
    m.jcc(Cc::Ne, "sq_nss");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_STR as i8);
    m.jcc(Cc::Ne, "sq_nss");
    m.e.mov_r(R::rdi, mem(R::rdi, 8));
    m.e.mov_r(R::rsi, mem(R::rsi, 8));
    m.call("rt_streq");
    m.e.ret();
    m.label("sq_nss");
    // FLT×FLT（NaN 不等、±0 相等——ucomisd 语义恰合）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_FLT as i8);
    m.jcc(Cc::Ne, "sq_nff");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_FLT as i8);
    m.jcc(Cc::Ne, "sq_nff");
    m.e.mov_r(R::r10, mem(R::rdi, 8));
    m.e.movq_x_r(X::x0, R::r10);
    m.e.mov_r(R::r10, mem(R::rsi, 8));
    m.e.movq_x_r(X::x1, R::r10);
    m.e.ucomisd(X::x0, X::x1);
    m.e.mov_r_imm32(R::rax, 0);
    m.jcc(Cc::Par, "sq_zero");
    m.jcc(Cc::Ne, "sq_zero");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
    m.label("sq_nff");
    // INT×FLT / FLT×INT（int_eq_small_f64：截断往返 + 下界含 −2^63）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_INT as i8);
    m.jcc(Cc::Ne, "sq_chka");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_FLT as i8);
    m.jcc(Cc::Eq, "sq_if");
    m.label("sq_chka");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_FLT as i8);
    m.jcc(Cc::Ne, "sq_ident");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_INT as i8);
    m.jcc(Cc::Ne, "sq_ident");
    m.e.mov_r(R::r10, mem(R::rdi, 8));
    m.e.movq_x_r(X::x0, R::r10); // 浮侧
    m.e.mov_r(R::r11, mem(R::rsi, 8)); // 整侧
    m.jmp("sq_mix");
    m.label("sq_if");
    m.e.mov_r(R::r11, mem(R::rdi, 8)); // 整侧
    m.e.mov_r(R::r10, mem(R::rsi, 8));
    m.e.movq_x_r(X::x0, R::r10); // 浮侧
    m.label("sq_mix");
    m.e.cvttsd2si(R::r10, X::x0);
    m.e.cvtsi2sd(X::x1, R::r10);
    m.e.ucomisd(X::x1, X::x0);
    m.jcc(Cc::Par, "sq_zero");
    m.jcc(Cc::Ne, "sq_zero");
    m.e.mov_r_imm64(R::r9, 0x43E0_0000_0000_0000); // +2^63
    m.e.movq_x_r(X::x2, R::r9);
    m.e.ucomisd(X::x0, X::x2);
    m.jcc(Cc::Ae, "sq_zero");
    m.e.mov_r_imm64(R::r9, 0xC3E0_0000_0000_0000); // −2^63
    m.e.movq_x_r(X::x2, R::r9);
    m.e.ucomisd(X::x0, X::x2);
    m.jcc(Cc::B, "sq_zero"); // 严格小于才拒；等于 −2^63 交给 i64 比对（D101）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r11);
    m.e.mov_r_imm32(R::rax, 0);
    m.jcc(Cc::Eq, "sq_one");
    m.e.ret();
    // BOOL×BOOL / FN×FN / BUILTIN×BUILTIN（值/同一性/同 ID）
    m.label("sq_ident");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_BOOL as i8);
    m.jcc(Cc::Ne, "sq_nb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_BOOL as i8);
    m.jcc(Cc::Eq, "sq_pay");
    m.label("sq_nb");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_FN as i8);
    m.jcc(Cc::Ne, "sq_nf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_FN as i8);
    m.jcc(Cc::Eq, "sq_pay");
    m.label("sq_nf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), TAG_BUILTIN as i8);
    m.jcc(Cc::Ne, "sq_zero");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r8), TAG_BUILTIN as i8);
    m.jcc(Cc::Ne, "sq_zero");
    m.label("sq_pay");
    m.e.mov_r(R::rax, mem(R::rdi, 8));
    m.e.mov_r(R::r10, mem(R::rsi, 8));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::r10);
    m.e.mov_r_imm32(R::rax, 0);
    m.jcc(Cc::Eq, "sq_one");
    m.label("sq_zero");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.ret();
    m.label("sq_one");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
    m.label("sq_null");
    die_static(m, MSG_NULLEQ);
}

// rt_sort_cmp(rdi/rsi=两元素 Val*) → rax=−1/0/1（D108：排序键比较的单一事实源）
// 分派与诊断与 ops::order/emit_cmp 排序臂逐字同源：Null 参与即 die（D037 全文）、
// 数族（INT/FLT/BIG 任意组合）按精确序（rt_cmp_i64_f64/rt_cmp_big_f64/rt_big_cmp）、
// 文字 rt_strcmp（码点序）、ARR/DICT/BOOL 同型 die（D106 教学文案）、其余混型
// rt_die_pair（「X 与 Y 不能比大小」）。仅排序消费；保全 r12–r15/rbx/rbp/rsp
// （bu_st 臂的循环寄存器跨调用存活）。
// ==================== D109：格式化（保留/取整——全语言半偶，甲案） ====================

/// rt_round_te(rdi = f64 位形) → rax = 结果位形——roundTiesToEven。
/// 与 fltspec::round_te_spec 同构同序（差分 20 万零差异后转录）：
/// |x| ≥ 2^52 已整原样；域内 cvttsd2si 精确截断、frac Sterbenz 精确、
/// tie 按整侧偶性；负号位翻转（−(+r) 语义同 spec 的 -r，含 ±0）。
fn emit_round_te(m: &mut Em) {
    m.label("rt_round_te");
    m.e.mov_r(R::rcx, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 63); // neg 位
    m.e.mov_r(R::rsi, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::rsi), 52);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rsi), 0x7FF); // eb
    m.e.mov_r(R::rax, R::rdi); // 原样返回臂的透传值
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rsi), 0x7FF);
    m.jcc(Cc::Eq, "rte_out");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rsi), 1023 + 52);
    m.jcc(Cc::Ae, "rte_out");
    // 域内：|x| → xmm0
    m.e.mov_r(R::r10, R::rdi);
    m.e.mov_r_imm64(R::r9, 0x7FFF_FFFF_FFFF_FFFF);
    m.e.alu_r_rm(AluOp::And, R::r10, OpRm::Reg(R::r9));
    m.e.movq_x_r(X::x0, R::r10);
    // ai = cvttsd2si(|x|)；i_f = (f64)ai
    m.e.cvttsd2si(R::r11, X::x0);
    m.e.cvtsi2sd(X::x1, R::r11);
    // frac = |x| − i_f（Sterbenz 精确）
    m.e.movq_x_r(X::x2, R::r10);
    m.e.subsd(X::x2, X::x1);
    // frac vs 0.5
    m.e.mov_r_imm64(R::r9, 0x3FE0_0000_0000_0000);
    m.e.movq_x_r(X::x3, R::r9);
    m.e.ucomisd(X::x2, X::x3);
    m.jcc(Cc::B, "rte_keep");
    m.jcc(Cc::Eq, "rte_tie");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::r11), 1); // frac > 0.5
    m.jmp("rte_mk");
    m.label("rte_tie");
    m.e.mov_r(R::r9, R::r11);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::r9), 1);
    m.jcc(Cc::Eq, "rte_keep"); // 整侧偶 → 保持
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.label("rte_keep");
    m.label("rte_mk");
    m.e.cvtsi2sd(X::x4, R::r11);
    m.e.movq_r_x(R::rax, X::x4);
    m.e.mov_r_imm64(R::r9, 0x8000_0000_0000_0000);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "rte_out");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::r9)); // 负号翻转（含 −0）
    m.label("rte_out");
    m.e.ret();
}

/// rt_fixed_place(rdi=数字串 StrObj*, rsi=n, rdx=neg) → rax=StrObj*——
/// 插小数点：n==0 原样；len ≤ n → 0.零×(n−len)数字；len > n → 前len−n.后n。
fn emit_fixed_place(m: &mut Em) {
    m.label("rt_fixed_place");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.mov_r(R::r12, R::rdi); // digits StrObj*
    m.e.mov_r(R::r13, R::rsi); // n
    m.e.mov_r(R::r14, R::rdx); // neg
    m.e.mov_r(R::rbx, mem(R::r12, 8)); // len
                                       // total：n==0 → len；len ≤ n → n+2；else len+1（再 +neg）
    m.e.mov_r(R::r15, R::rbx);
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "fp_have");
    m.e.mov_r(R::r15, R::r13);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 2);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rbx), R::r13);
    m.jcc(Cc::Be, "fp_have");
    m.e.mov_r(R::r15, R::rbx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.label("fp_have");
    // total（含负号位）直接进 r15——str_new 自写 len=分配长、fp_ret 再回写同值
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Eq, "fp_noan");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 1);
    m.label("fp_noan");
    m.e.mov_r(R::rdi, R::r15);
    m.call("rt_str_new"); // rax = bytes（str_new 家规：返 bytes——D128 实锤：
                          // 曾当对象用：游标落 bytes+16＝下一块 bump，内容被下一次分配当头踩掉
                          // （fuzz 字典面实锤 01 00 00＝dict 头 rc），假对象读回单次自洽故直印假绿）
    m.e.mov_r(R::r9, R::rax);
    m.e.mov_r(R::r10, R::rax); // dst 游标 = bytes 本身
                               // neg → '-'
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Eq, "fp_sign_d");
    m.e.mov_r_imm32(R::rax, 0x2D);
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.label("fp_sign_d");
    m.e.lea_r_m(R::rsi, Mem::disp(R::r12, 16)); // src bytes 地址（lea）
                                                // n==0：整串
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Ne, "fp_nz");
    m.e.mov_r(R::rdi, R::r10);
    m.e.mov_r(R::rdx, R::rbx);
    m.call("rt_memcpy");
    m.jmp("fp_ret");
    m.label("fp_nz");
    m.e.mov_r(R::r8, R::rbx); // len 暂存（memcpy 只碰 rax/rdx/rsi/rdi）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rbx), R::r13);
    m.jcc(Cc::A, "fp_cut");
    // len ≤ n：'0' '.' 零×(n−len) 数字
    m.e.mov_r_imm32(R::rax, 0x30);
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    m.e.mov_r_imm32(R::rax, 0x2E);
    m.e.mov_rm8_r8(mem(R::r10, 1), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 2);
    m.e.mov_r(R::rcx, R::r13);
    m.e.alu_rm_r(AluOp::Sub, R::rcx, R::r8);
    m.label("fp_zl");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "fp_zd");
    m.e.mov_r_imm32(R::rax, 0x30);
    m.e.mov_rm8_r8(mem(R::r10, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("fp_zl");
    m.label("fp_zd");
    m.e.mov_r(R::rdi, R::r10);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r12, 16)); // src bytes 地址（lea）
    m.e.mov_r(R::rdx, R::r8);
    m.call("rt_memcpy");
    m.jmp("fp_ret");
    m.label("fp_cut");
    // len > n：前 len−n 位、'.'、后 n 位
    m.e.mov_r(R::rdi, R::r10);
    m.e.mov_r(R::rdx, R::r8);
    m.e.alu_rm_r(AluOp::Sub, R::rdx, R::r13);
    m.e.mov_r(R::r14, R::rdx);
    m.call("rt_memcpy");
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_r(AluOp::Add, R::rdi, R::r14);
    m.e.mov_r_imm32(R::rax, 0x2E);
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r12, 16)); // src bytes 地址（lea）
    m.e.alu_rm_r(AluOp::Add, R::rsi, R::r14);
    m.e.mov_r(R::rdx, R::r13);
    m.call("rt_memcpy");
    m.label("fp_ret");
    m.e.mov_rm_r(mem(R::r9, -8), R::r15); // len 回写对象+8 = bytes−8（家规；曾 bytes+8）
    m.e.mov_r(R::rax, R::r9);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 16); // 返回对象 = bytes−16（家规同 rt_str_cat）
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_fixed_flt(rdi = f64 位形, rsi = n) → rax = StrObj*——FLT 通路：
/// m·2^e → m·5^N·2^(e+N)；t ≥ 0 直乘、t < 0 对 2^(−t) 半偶除
/// （m·5^N 是精确 BIG——tie 判定位级无舍入）。与 fixed_spec 同构。
fn emit_fixed_flt(m: &mut Em) {
    m.label("rt_fixed_flt");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 48);
    m.e.mov_r(R::r12, R::rdi); // 位形
    m.e.mov_r(R::r13, R::rsi); // n
                               // neg 槽 [rbp-8]；m5 槽 [rbp-16]；t/s 槽 [rbp-24]
    m.e.mov_r(R::rcx, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 63);
    m.e.mov_rm_r(mem(R::rbp, -8), R::rcx);
    m.e.mov_r(R::rsi, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rsi), 52);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rsi), 0x7FF); // eb
    m.e.mov_r(R::rax, R::r12);
    m.e.mov_r_imm64(R::r9, 0x000F_FFFF_FFFF_FFFF);
    m.e.alu_r_rm(AluOp::And, R::rax, OpRm::Reg(R::r9));
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rsi), 0);
    m.jcc(Cc::Ne, "ff_n");
    m.e.mov_r_imm64(R::r14, (-1074i64) as u64); // e（次正规）
    m.jmp("ff_mh");
    m.label("ff_n");
    m.e.mov_r_imm64(R::r9, 0x0010_0000_0000_0000);
    m.e.alu_r_rm(AluOp::Or, R::rax, OpRm::Reg(R::r9));
    m.e.mov_r(R::r9, R::rsi);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::r9), 1075);
    m.e.mov_r(R::r14, R::r9); // e = eb − 1075
    m.label("ff_mh");
    m.e.mov_r(R::rdi, R::rax); // m（< 2^53）
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax); // BIG_m
    m.e.mov_r_imm32(R::rdi, 5);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_pow_bin"); // 5^n
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.mov_r(R::rsi, R::rax);
    m.call("rt_big_mul");
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax); // m5
    m.e.mov_r(R::rax, R::r14);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r13); // t = e + n
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "ff_div");
    // t ≥ 0：I = mul(m5, pow_bin(2, t))
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -24));
    m.call("rt_pow_bin");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.mov_r(R::rsi, R::rax);
    m.call("rt_big_mul");
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax); // I
    m.jmp("ff_str");
    m.label("ff_div");
    // s = −t；two_s = pow_bin(2, s)；(q, r) = divmod(m5, two_s)；half = pow_bin(2, s−1)
    // （r9 残 eb−1075 非 0——D105 残值同族；清零后取负）
    m.e.mov_r(R::rbx, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::r9, OpRm::Reg(R::r9));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r9), R::rbx);
    m.e.mov_r(R::rbx, R::r9);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::rbx);
    m.call("rt_pow_bin");
    m.e.mov_rm_r(mem(R::rbp, -24), R::rax); // two_s
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.mov_r(R::rsi, mem(R::rbp, -24));
    m.call("rt_big_divmod"); // rax=q rdx=r
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax); // q
    m.e.mov_rm_r(mem(R::rbp, -32), R::rdx); // r（跨 pow_bin 调用——r15 不在其保全集）
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::rbx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 1);
    m.call("rt_pow_bin"); // half = 2^(s−1)
    m.e.mov_r(R::rdi, mem(R::rbp, -32));
    m.e.mov_r(R::rsi, R::rax);
    m.call("rt_big_cmp"); // −1/0/1
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Eq, "ff_tie");
    m.jcc(Cc::Gt, "ff_up");
    m.jmp("ff_strq");
    m.label("ff_tie");
    m.e.mov_r(R::rax, mem(R::rbp, -16));
    m.e.mov_r(R::rax, mem(R::rax, 16)); // limb0
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Eq, "ff_strq"); // q 偶 → 保持
    m.label("ff_up");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.e.mov_r_imm32(R::rsi, 1);
    m.call("rt_big_add_i64");
    m.e.mov_rm_r(mem(R::rbp, -16), R::rax);
    m.label("ff_strq");
    m.label("ff_str");
    m.e.mov_r(R::rdi, mem(R::rbp, -16));
    m.call("rt_big_to_str"); // 纯数字串（I ≥ 0）
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r13);
    m.e.mov_r(R::rdx, mem(R::rbp, -8)); // neg
    m.call("rt_fixed_place");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 48);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

fn emit_sort_cmp(m: &mut Em) {
    m.label("rt_sort_cmp");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.push_r(R::rbx);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    // A/B 副本入帧槽（die_pair 需 Val*；rdi/rsi 可能与 rbp 无关）
    m.e.mov_r(R::rax, mem(R::rdi, 0));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.mov_r(R::rax, mem(R::rdi, 8));
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax);
    m.e.mov_r(R::rax, mem(R::rsi, 0));
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.mov_r(R::rax, mem(R::rsi, 8));
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.mov_r(R::r12, mem(R::rdi, 0)); // tagA
    m.e.mov_r(R::r13, mem(R::rsi, 0)); // tagB
    m.e.mov_r(R::rbx, R::rdi); // &A
    m.e.mov_r(R::r14, R::rsi); // &B
                               // Null 任意 → die（D037 全文——与 ops::cmp 排序臂同文）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_NULL as i8);
    m.jcc(Cc::Eq, "stc_null");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_NULL as i8);
    m.jcc(Cc::Eq, "stc_null");
    // INT×INT：载荷直比
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_INT as i8);
    m.jcc(Cc::Ne, "stc_nii");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_INT as i8);
    m.jcc(Cc::Ne, "stc_nii");
    m.e.mov_r(R::rax, mem(R::rbx, 8));
    m.e.mov_r(R::rcx, mem(R::r14, 8));
    m.e.alu_rm_r(AluOp::Cmp, R::rax, R::rcx);
    m.e.mov_r_imm32(R::rax, 0);
    m.jcc(Cc::Lt, "stc_neg");
    m.jcc(Cc::Gt, "stc_pos");
    m.jmp("stc_ret");
    m.label("stc_nii");
    // INT×FLT / FLT×INT（A5-B 精确序——D108 围栏实证：曾缺此路，
    // [3.5, 2] 落 stc_pair die「数 与 数 不能比大小」；emit_cmp 的 cf_bi/cf_ai 同构）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_INT as i8);
    m.jcc(Cc::Ne, "stc_nif");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_FLT as i8);
    m.jcc(Cc::Ne, "stc_nif");
    m.e.mov_r(R::rdi, mem(R::rbx, 8)); // a=INT 载荷
    m.e.mov_r(R::r10, mem(R::r14, 8)); // b=FLT 载荷
    m.e.movq_x_r(X::x0, R::r10);
    m.call("rt_cmp_i64_f64");
    m.jmp("stc_ret");
    m.label("stc_nif");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_FLT as i8);
    m.jcc(Cc::Ne, "stc_nfi");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_INT as i8);
    m.jcc(Cc::Ne, "stc_nfi");
    m.e.mov_r(R::rdi, mem(R::r14, 8)); // b=INT 载荷
    m.e.mov_r(R::r10, mem(R::rbx, 8)); // a=FLT 载荷
    m.e.movq_x_r(X::x0, R::r10);
    m.call("rt_cmp_i64_f64");
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.jmp("stc_ret");
    m.label("stc_nfi");
    // FLT×FLT：ucomisd（Par→0——语言无 NaN，防御位与 f64cmp 同判）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_FLT as i8);
    m.jcc(Cc::Ne, "stc_nff");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_FLT as i8);
    m.jcc(Cc::Ne, "stc_nff");
    m.e.mov_r(R::r10, mem(R::rbx, 8));
    m.e.movq_x_r(X::x0, R::r10);
    m.e.mov_r(R::r10, mem(R::r14, 8));
    m.e.movq_x_r(X::x1, R::r10);
    m.e.ucomisd(X::x0, X::x1);
    m.e.mov_r_imm32(R::rax, 0);
    m.jcc(Cc::Par, "stc_ret");
    m.jcc(Cc::B, "stc_neg");
    m.jcc(Cc::A, "stc_pos");
    m.jmp("stc_ret");
    m.label("stc_nff");
    // BIG 路由（镜像 emit_cmp 排序臂 cb_a/cb 结构——仅排序族）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_BIG as i8);
    m.jcc(Cc::Eq, "stc_ba");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_BIG as i8);
    m.jcc(Cc::Eq, "stc_bb");
    m.jmp("stc_nbig");
    m.label("stc_ba"); // a=BIG
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_BIG as i8);
    m.jcc(Cc::Eq, "stc_bab");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_FLT as i8);
    m.jcc(Cc::Eq, "stc_baf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_INT as i8);
    m.jcc(Cc::Eq, "stc_bai");
    m.jmp("stc_pair");
    m.label("stc_bab");
    m.e.mov_r(R::rdi, mem(R::rbx, 8));
    m.e.mov_r(R::rsi, mem(R::r14, 8));
    m.call("rt_big_cmp");
    m.jmp("stc_ret");
    m.label("stc_baf");
    m.e.mov_r(R::rdi, mem(R::rbx, 8));
    m.e.mov_r(R::r10, mem(R::r14, 8));
    m.e.movq_x_r(X::x0, R::r10);
    m.call("rt_cmp_big_f64");
    m.jmp("stc_ret");
    m.label("stc_bai");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbx, 8));
    m.call("rt_big_cmp");
    m.jmp("stc_ret");
    m.label("stc_bb"); // b=BIG（a 非 BIG）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_FLT as i8);
    m.jcc(Cc::Eq, "stc_bbf");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_INT as i8);
    m.jcc(Cc::Eq, "stc_bbi");
    m.jmp("stc_pair");
    m.label("stc_bbf");
    m.e.mov_r(R::rdi, mem(R::r14, 8));
    m.e.mov_r(R::r10, mem(R::rbx, 8));
    m.e.movq_x_r(X::x0, R::r10);
    m.call("rt_cmp_big_f64");
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.jmp("stc_ret");
    m.label("stc_bbi");
    m.e.mov_r(R::rdi, mem(R::rbx, 8));
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::r14, 8));
    m.call("rt_big_cmp");
    m.jmp("stc_ret");
    m.label("stc_nbig");
    // STR×STR：rt_strcmp（无符号字节序＝码点序，D038）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_STR as i8);
    m.jcc(Cc::Ne, "stc_nss");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_STR as i8);
    m.jcc(Cc::Ne, "stc_nss");
    m.e.mov_r(R::rdi, mem(R::rbx, 8));
    m.e.mov_r(R::rsi, mem(R::r14, 8));
    m.call("rt_strcmp");
    m.jmp("stc_ret");
    m.label("stc_nss");
    // 同型不可序（D106 教学文案）：ARR×ARR / DICT×DICT / BOOL×BOOL
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_ARR as i8);
    m.jcc(Cc::Ne, "stc_naa");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_ARR as i8);
    m.jcc(Cc::Ne, "stc_pair");
    die_static(m, MSG_ARR_CMP);
    m.label("stc_naa");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_DICT as i8);
    m.jcc(Cc::Ne, "stc_ndd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_DICT as i8);
    m.jcc(Cc::Ne, "stc_pair");
    die_static(m, MSG_DICT_CMP);
    m.label("stc_ndd");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), TAG_BOOL as i8);
    m.jcc(Cc::Ne, "stc_pair");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r13), TAG_BOOL as i8);
    m.jcc(Cc::Ne, "stc_pair");
    die_static(m, MSG_BOOLEQ);
    // 其余混型（含 FN/BUILTIN 同型）→「X 与 Y 不能比大小」（ops::cmp 同文）
    m.label("stc_pair");
    m.mov_r_sym(R::rdi, DataSym::Static(PAIR_CMP_A));
    m.e.mov_r_imm32(R::rsi, PAIR_CMP_A.len() as i32);
    // rt_die_pair 约定 rdx/rcx＝tag **值**（cgen.rs die_pair 同：mov rdx,lcl(a)）——
    // 曾误用 lea 传 Val 副本地址（D108 围栏：报「函数 与 函数」）。
    m.e.mov_r(R::rdx, mem(R::rbp, -48));
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.mov_r_sym(R::r8, DataSym::Static(PAIR_CMP_B));
    m.e.mov_r_imm32(R::r9, PAIR_CMP_B.len() as i32);
    emit_code(m, "不可比"); // D107：排序混型对（stc_pair——码固定）
    m.call("rt_die_pair");
    m.label("stc_null");
    die_static(m, MSG_NULLEQ);
    m.label("stc_neg");
    m.e.mov_r_imm32(R::rax, -1);
    m.jmp("stc_ret");
    m.label("stc_pos");
    m.e.mov_r_imm32(R::rax, 1);
    m.label("stc_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

// ==================== 浮点打印（fltspec 的逐步机器码转录） ====================

/// u384 本地槽 ← [rsi] × rcx（展开 6 字；clobber rax/rdx/r11）
fn flt_mul(m: &mut Em, dst: i32) {
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11));
    for w in 0..6 {
        let o = w * 8;
        m.e.mov_r(R::rax, mem(R::rsi, o));
        m.e.mul_rm(OpRm::Reg(R::rcx));
        m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11);
        m.e.alu_rm_imm8(AluOp::Adc, OpRm::Reg(R::rdx), 0);
        m.e.mov_rm_r(lcl(dst + o), R::rax);
        m.e.mov_r(R::r11, R::rdx);
    }
}

/// 本地槽 ← 槽(src) 单字 + 高 5 字清零
fn flt_store_u64(m: &mut Em, dst: i32, src: i32) {
    m.e.mov_r(R::rax, lcl(src));
    m.e.mov_rm_r(lcl(dst), R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    for w in 1..6 {
        m.e.mov_rm_r(lcl(dst + w * 8), R::rax);
    }
}

/// u384 本地槽 <<= [O_E2]（D303：域内 |移位| ≤ 191 → 字移位 w ∈ {0,1,2} 循环＋
/// 余量 shld 链。旧单字窗把 2^-140 一类 e2 ∈ [128,191] 的移位截断，舍入区间
/// 整体错位——2 的幂下边界修复后仍需本条才能全域对齐 fltspec）
fn flt_shl(m: &mut Em, dst: i32, tag: &str) {
    m.e.mov_r(R::r10, lcl(O_E2));
    m.e.mov_r(R::rcx, R::r10);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 63); // cl = 低 6 位
    m.e.mov_r(R::r11, R::r10);
    m.e.shr_rm_imm8(OpRm::Reg(R::r11), 6); // w
    let lp = format!("fs_wl{}", tag);
    let ns = format!("fs_ns{}", tag);
    let dn = format!("fs_dn{}", tag);
    m.label(&lp);
    m.e.test_rm_r(OpRm::Reg(R::r11), R::r11);
    m.jcc(Cc::Eq, &ns);
    for i in (1..6).rev() {
        m.e.mov_r(R::rax, lcl(dst + (i - 1) * 8));
        m.e.mov_rm_r(lcl(dst + i * 8), R::rax);
    }
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm_r(lcl(dst), R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 1);
    m.jmp(&lp);
    m.label(&ns);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, &dn);
    for i in (1..6).rev() {
        m.e.mov_r(R::rax, lcl(dst + (i - 1) * 8));
        m.e.shld_rm_r_cl(lcl(dst + i * 8), R::rax);
    }
    m.e.shl_rm_cl(lcl(dst));
    m.label(&dn);
}

/// 候选归一：尾零折入 j（j<0 且 n%10==0 且 n≠0——fltspec::norm_cand 同律）
fn flt_norm(m: &mut Em, tag: &str) {
    let lp = format!("fn_lp{}", tag);
    let dn = format!("fn_dn{}", tag);
    m.label(&lp);
    m.e.mov_r(R::rax, lcl(O_J));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Ge, &dn);
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, &dn);
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r_imm32(R::r8, 10);
    m.e.div_rm(OpRm::Reg(R::r8));
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Ne, &dn);
    m.e.mov_rm_r(lcl(O_N), R::rax);
    m.e.mov_r(R::rax, lcl(O_J));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_J), R::rax);
    m.jmp(&lp);
    m.label(&dn);
}

/// 最短往返判定（u384 通路——fltspec::round_trips 逐步同构）：
/// O_N×10^O_J 是否落在 f=m0×2^(-k0) 的舍入区间。D303 两处修复：
/// ①2 的幂下边界（m0==2^52 且 k0<1074）——前驱在低一阶 binade，区间为
/// (4m0−1, 4m0+2)×2^(-k0-2)，下界窄一半；②移位窗由 flt_shl 循环承载。
/// 成功跳 out，失败跳 fail（两候选各调一次——pick_d 同律同序）。
fn flt_rt(m: &mut Em, tag: &str, out: &str, fail: &str) {
    let normal = format!("f_rtb{}", tag);
    let sh = format!("f_rt_sh{}", tag);
    let shr = format!("f_rt_shr{}", tag);
    let jc = format!("f_rt_jc{}", tag);
    let cmp = format!("f_rt_cmp{}", tag);
    let jz = format!("f_rt_jz{}", tag);
    let jl = format!("f_rt_jl{}", tag);
    let g1 = format!("f_g1{}", tag);
    // 下边界判定：m0 == 2^52 && k0 < 1074
    m.e.mov_r(R::r10, lcl(O_M0));
    m.e.mov_r_imm64(R::r11, 1u64 << 52);
    m.e.alu_r_rm(AluOp::Cmp, R::r10, OpRm::Reg(R::r11));
    m.jcc(Cc::Ne, &normal);
    m.e.mov_r(R::r10, lcl(O_K0));
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r10), 1074);
    m.jcc(Cc::Ge, &normal);
    // 下边界：lo=4m0−1，hi=4m0+2，s=k0+2
    m.e.mov_r(R::rax, lcl(O_M0));
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(lcl(O_ND), R::r10); // lo
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 2);
    m.e.mov_rm_r(lcl(O_PTR), R::r10); // hi
    m.e.mov_r(R::rax, lcl(O_K0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 2);
    m.e.alu_r_rm(AluOp::Add, R::rax, lcl(O_J));
    m.e.mov_rm_r(lcl(O_E2), R::rax); // e2 = k0+2+j
    m.jmp(&jc);
    m.label(&normal);
    m.e.mov_r(R::rax, lcl(O_M0));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rax);
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(lcl(O_ND), R::r10); // lo
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(lcl(O_PTR), R::r10); // hi
    m.e.mov_r(R::rax, lcl(O_K0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_r_rm(AluOp::Add, R::rax, lcl(O_J));
    m.e.mov_rm_r(lcl(O_E2), R::rax); // e2 = k0+1+j
    m.label(&jc);
    m.e.mov_r(R::rax, lcl(O_J));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, &jz);
    m.jcc(Cc::S, &jl);
    // j > 0：L = P5[j]×n；R± = lo/hi
    m.mov_r_sym(R::rsi, DataSym::P5);
    m.e.mov_r_imm32(R::r11, 48);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r11));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::rax);
    m.e.mov_r(R::rcx, lcl(O_N));
    flt_mul(m, O_L);
    flt_store_u64(m, O_RLO, O_ND);
    flt_store_u64(m, O_RHI, O_PTR);
    m.jmp(&sh);
    m.label(&jl);
    m.e.neg_rm(OpRm::Reg(R::rax)); // q = −j
    m.e.mov_r_imm32(R::r11, 48);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r11));
    m.mov_r_sym(R::rsi, DataSym::P5);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::rax);
    flt_store_u64(m, O_L, O_N);
    m.e.mov_r(R::rcx, lcl(O_ND));
    flt_mul(m, O_RLO);
    m.e.mov_r(R::rcx, lcl(O_PTR));
    flt_mul(m, O_RHI);
    m.jmp(&sh);
    m.label(&jz);
    flt_store_u64(m, O_L, O_N);
    flt_store_u64(m, O_RLO, O_ND);
    flt_store_u64(m, O_RHI, O_PTR);
    m.label(&sh);
    m.e.mov_r(R::rax, lcl(O_E2));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, &shr);
    flt_shl(m, O_L, tag);
    m.jmp(&cmp);
    m.label(&shr);
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.e.mov_rm_r(lcl(O_E2), R::rax);
    flt_shl(m, O_RLO, &format!("{}A", tag));
    flt_shl(m, O_RHI, &format!("{}B", tag));
    m.label(&cmp);
    // even = (m0 & 1) == 0 → O_SCR
    m.e.mov_r(R::rax, lcl(O_M0));
    m.e.test_rm_imm32(OpRm::Reg(R::rax), 1);
    m.e.mov_r_imm32(R::r10, 0);
    m.jcc(Cc::Eq, &format!("f_ev1{}", tag));
    m.e.mov_rm_r(lcl(O_SCR), R::r10);
    m.jmp(&format!("f_ev0{}", tag));
    m.label(&format!("f_ev1{}", tag));
    m.e.mov_r_imm32(R::r10, 1);
    m.e.mov_rm_r(lcl(O_SCR), R::r10);
    m.label(&format!("f_ev0{}", tag));
    flt_cmp3(m, O_L, O_RLO, &format!("{}A", tag));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 2);
    m.jcc(Cc::Eq, &g1);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Ne, fail);
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, fail); // 等于下界：仅偶尾数算通过（ties-to-even）
    m.label(&g1);
    flt_cmp3(m, O_L, O_RHI, &format!("{}B", tag));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Eq, out);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 0);
    m.jcc(Cc::Ne, fail);
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, fail); // 等于上界：仅偶尾数算通过
    m.jmp(out);
}

/// 最短往返判定（BigObj 通路——fltspec::round_trips_big 逐步同构）。
/// D303：与 flt_rt 同律——2 的幂下边界换 (4m0−1, 4m0+2)×2^(-k0-2)；
/// 双候选由调用侧先行切换 O_N/O_J 后各调一次。
fn flt_rt_big(m: &mut Em, tag: &str, out: &str, fail: &str) {
    let normal = format!("fbrtb{}", tag);
    let sh = format!("fbrt_sh{}", tag);
    let shr = format!("fbrt_shr{}", tag);
    let jc = format!("fbrt_jc{}", tag);
    let cmp = format!("fbrt_cmp{}", tag);
    let jz = format!("fbrt_jz{}", tag);
    let jl = format!("fbrt_jl{}", tag);
    let g1 = format!("fbg1{}", tag);
    // 下边界判定：m0 == 2^52 && k0 < 1074
    m.e.mov_r(R::r10, lcl(O_M0));
    m.e.mov_r_imm64(R::r11, 1u64 << 52);
    m.e.alu_r_rm(AluOp::Cmp, R::r10, OpRm::Reg(R::r11));
    m.jcc(Cc::Ne, &normal);
    m.e.mov_r(R::r10, lcl(O_K0));
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r10), 1074);
    m.jcc(Cc::Ge, &normal);
    m.e.mov_r(R::rax, lcl(O_M0));
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(lcl(O_ND), R::r10); // lo
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 2);
    m.e.mov_rm_r(lcl(O_PTR), R::r10); // hi
    m.e.mov_r(R::rax, lcl(O_K0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 2);
    m.e.alu_r_rm(AluOp::Add, R::rax, lcl(O_J));
    m.e.mov_rm_r(lcl(O_E2), R::rax); // e = k0+2+j
    m.jmp(&jc);
    m.label(&normal);
    m.e.mov_r(R::rax, lcl(O_M0));
    m.e.alu_r_rm(AluOp::Add, R::rax, OpRm::Reg(R::rax)); // 2·m0
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(lcl(O_ND), R::r10); // lo
    m.e.mov_r(R::r10, R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(lcl(O_PTR), R::r10); // hi
    m.e.mov_r(R::rax, lcl(O_K0));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.alu_r_rm(AluOp::Add, R::rax, lcl(O_J));
    m.e.mov_rm_r(lcl(O_E2), R::rax); // e
    m.label(&jc);
    m.e.mov_r(R::rax, lcl(O_J));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, &jz);
    m.jcc(Cc::S, &jl);
    // j > 0：L = 5^j × n；R = lo/hi（幂暂驻 O_L——跨调用持指针走槽，M8-1 房规）
    m.e.mov_r_imm32(R::rdi, 5);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, lcl(O_J));
    m.call("rt_pow_bin");
    m.e.mov_rm_r(lcl(O_L), R::rax); // 5^j
    m.e.mov_r(R::rdi, lcl(O_N));
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, lcl(O_L));
    m.call("rt_big_mul");
    m.e.mov_rm_r(lcl(O_L), R::rax); // L
    m.e.mov_r(R::rdi, lcl(O_ND));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(lcl(O_RLO), R::rax);
    m.e.mov_r(R::rdi, lcl(O_PTR));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(lcl(O_RHI), R::rax);
    m.jmp(&sh);
    m.label(&jl); // j < 0：R = (2m0±1)×5^q（q=−j）；L = n（5^q 暂驻 O_SCR）
    m.e.mov_r_imm32(R::rdi, 5);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rax, lcl(O_J));
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.e.mov_r(R::rsi, R::rax); // q
    m.call("rt_pow_bin"); // 5^q
    m.e.mov_rm_r(lcl(O_SCR), R::rax); // 5^q（even 在比较前重算，O_SCR 此间空闲）
    m.e.mov_r(R::rdi, lcl(O_ND));
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, lcl(O_SCR));
    m.call("rt_big_mul");
    m.e.mov_rm_r(lcl(O_RLO), R::rax);
    m.e.mov_r(R::rdi, lcl(O_PTR));
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, lcl(O_SCR));
    m.call("rt_big_mul");
    m.e.mov_rm_r(lcl(O_RHI), R::rax);
    m.e.mov_r(R::rdi, lcl(O_N));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(lcl(O_L), R::rax);
    m.jmp(&sh);
    m.label(&jz); // j == 0
    m.e.mov_r(R::rdi, lcl(O_N));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(lcl(O_L), R::rax);
    m.e.mov_r(R::rdi, lcl(O_ND));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(lcl(O_RLO), R::rax);
    m.e.mov_r(R::rdi, lcl(O_PTR));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(lcl(O_RHI), R::rax);
    m.label(&sh); // e ≥ 0：L ×= 2^e；e < 0：R×= 2^|e|
    m.e.mov_r(R::rax, lcl(O_E2));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, &shr);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, lcl(O_E2));
    m.call("rt_pow_bin");
    m.e.mov_r(R::r10, R::rax);
    m.e.mov_r(R::rdi, lcl(O_L));
    m.e.mov_r(R::rsi, R::r10);
    m.call("rt_big_mul");
    m.e.mov_rm_r(lcl(O_L), R::rax);
    m.jmp(&cmp);
    m.label(&shr);
    m.e.mov_r(R::rax, lcl(O_E2));
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.e.mov_rm_r(lcl(O_E2), R::rax);
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, lcl(O_E2));
    m.call("rt_pow_bin");
    m.e.mov_rm_r(lcl(O_SCR), R::rax); // 2^|e| 驻槽——两次 big_mul 复用（M8-1 房规）
    m.e.mov_r(R::rdi, lcl(O_RLO));
    m.e.mov_r(R::rsi, lcl(O_SCR));
    m.call("rt_big_mul");
    m.e.mov_rm_r(lcl(O_RLO), R::rax);
    m.e.mov_r(R::rdi, lcl(O_RHI));
    m.e.mov_r(R::rsi, lcl(O_SCR));
    m.call("rt_big_mul");
    m.e.mov_rm_r(lcl(O_RHI), R::rax);
    m.label(&cmp);
    // even = (m0 & 1) == 0 → O_SCR
    m.e.mov_r(R::rax, lcl(O_M0));
    m.e.test_rm_imm32(OpRm::Reg(R::rax), 1);
    m.e.mov_r_imm32(R::r10, 0);
    m.jcc(Cc::Eq, &format!("fbev1{}", tag));
    m.e.mov_rm_r(lcl(O_SCR), R::r10);
    m.jmp(&format!("fbev0{}", tag));
    m.label(&format!("fbev1{}", tag));
    m.e.mov_r_imm32(R::r10, 1);
    m.e.mov_rm_r(lcl(O_SCR), R::r10);
    m.label(&format!("fbev0{}", tag));
    // gt_lo：L > Rlo 或（L == Rlo 且偶尾数）——rt_big_cmp → rax ∈ {−1,0,1}
    m.e.mov_r(R::rdi, lcl(O_L));
    m.e.mov_r(R::rsi, lcl(O_RLO));
    m.call("rt_big_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Eq, &g1);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, fail); // −1 → 不大于下界
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, fail); // 等于下界：仅偶尾数通过（ties-to-even）
    m.label(&g1);
    // lt_hi：L < Rhi 或（L == Rhi 且偶尾数）
    m.e.mov_r(R::rdi, lcl(O_L));
    m.e.mov_r(R::rsi, lcl(O_RHI));
    m.call("rt_big_cmp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), -1);
    m.jcc(Cc::Eq, out);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, fail); // +1 → 不小于上界
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, fail);
    m.jmp(out);
}

/// u384 比较 a vs b（均本地槽）→ rax = 2(GT) / 1(LT) / 0(EQ)
fn flt_cmp3(m: &mut Em, a: i32, b: i32, tag: &str) {
    let gt = format!("fc_gt{}", tag);
    let lt = format!("fc_lt{}", tag);
    let dn = format!("fc_dn{}", tag);
    for w in (0..6).rev() {
        m.e.mov_r(R::rax, lcl(b + w * 8));
        m.e.alu_rm_r(AluOp::Cmp, lcl(a + w * 8), R::rax); // cmp a_w, b_w
        m.jcc(Cc::A, &gt);
        m.jcc(Cc::B, &lt);
    }
    m.e.mov_r_imm32(R::rax, 0);
    m.jmp(&dn);
    m.label(&gt);
    m.e.mov_r_imm32(R::rax, 2);
    m.jmp(&dn);
    m.label(&lt);
    m.e.mov_r_imm32(R::rax, 1);
    m.label(&dn);
}

/// u384 本地 a vs [rsi]（表项）→ rax = 2/1/0（同上）
fn flt_cmp3_ptr(m: &mut Em, a: i32, tag: &str) {
    let gt = format!("fp_gt{}", tag);
    let lt = format!("fp_lt{}", tag);
    let dn = format!("fp_dn{}", tag);
    for w in (0..6).rev() {
        m.e.mov_r(R::rax, mem(R::rsi, w * 8));
        m.e.alu_rm_r(AluOp::Cmp, lcl(a + w * 8), R::rax); // cmp a_w, 表项字
        m.jcc(Cc::A, &gt);
        m.jcc(Cc::B, &lt);
    }
    m.e.mov_r_imm32(R::rax, 0);
    m.jmp(&dn);
    m.label(&gt);
    m.e.mov_r_imm32(R::rax, 2);
    m.jmp(&dn);
    m.label(&lt);
    m.e.mov_r_imm32(R::rax, 1);
    m.label(&dn);
}

/// fold：n = Σ digits[hi..lo]（hi 槽给出；lo 槽给出或 None=到 0 含）→ rax
fn flt_fold(m: &mut Em, hi: i32, lo: Option<i32>, tag: &str) {
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r(R::r10, lcl(hi));
    m.e.mov_r_imm32(R::r8, 10);
    let lp = format!("ff_lp{}", tag);
    m.label(&lp);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r8));
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, O_DIG));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10);
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rdx), R::rdx);
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rdx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    match lo {
        Some(off) => {
            m.e.mov_r(R::r11, lcl(off));
            m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r11);
            m.jcc(Cc::Ge, &lp);
        }
        None => {
            m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 0);
            m.jcc(Cc::Ge, &lp);
        }
    }
}

/// 内联：静态串写入 [r12] 缓冲 → rax=len → 返回
fn flt_buf_static(m: &mut Em, s: &'static str) {
    m.e.mov_r(R::rdi, R::r15);
    m.mov_r_sym(R::rsi, DataSym::Static(s));
    m.e.mov_r_imm32(R::rdx, s.len() as i32);
    m.call("rt_memcpy");
    m.e.mov_r_imm32(R::rax, s.len() as i32);
    m.jmp("f_ret");
}

/// 内联：rt_die(Static(s))
fn flt_die(m: &mut Em, s: &'static str) {
    m.mov_r_sym(R::rdi, DataSym::Static(s));
    m.e.mov_r_imm32(R::rsi, s.len() as i32);
    emit_code(m, errcode::classify(s)); // D107：与 死文 镜像同构
    m.call("rt_die");
}

/// rt_flt_to_buf(rdi = f64 位形, rsi = 目标缓冲 ≥128B) → rax = len
fn emit_flt_to_buf(m: &mut Em) {
    m.label("rt_flt_to_buf");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), FLT_FRAME + 8);
    m.e.mov_r(R::r15, R::rsi); // 目标缓冲（r12 被调保存——内部调用不碰）

    // ── A. 特殊值：NaN/±inf/±0 ──
    m.e.mov_r(R::rax, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53); // exp 场
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Ne, "fA_zero");
    m.e.mov_r(R::rax, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 12);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "fA_nan");
    m.e.mov_r(R::rax, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 63); // 符号位
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "fA_inf");
    flt_buf_static(m, S_NINF);
    m.label("fA_inf");
    flt_buf_static(m, S_INF);
    m.label("fA_nan");
    flt_buf_static(m, S_NAN);
    m.label("fA_zero");
    m.e.mov_r(R::rax, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "fB");
    flt_buf_static(m, S_ZERO);

    // ── B. 分解：m0/k0；剥离；折叠；整值快路径 ──
    m.label("fB");
    m.e.mov_r(R::rax, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 63); // sign = bits >> 63
    m.e.mov_rm_r(lcl(O_SIGN), R::rax);
    m.e.mov_r(R::rax, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 12); // frac
    m.e.mov_r(R::rcx, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 53); // exp
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "fB_norm");
    m.e.mov_rm_r(lcl(O_M0), R::rax); // 次正规：m0=frac
    m.e.mov_r_imm32(R::r10, 1074);
    m.e.mov_rm_r(lcl(O_K0), R::r10);
    m.jmp("fB_strip");
    m.label("fB_norm");
    m.e.mov_r_imm64(R::r10, 1u64 << 52);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(lcl(O_M0), R::rax);
    m.e.mov_r_imm32(R::r10, 1075);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rcx);
    m.e.mov_rm_r(lcl(O_K0), R::r10);
    m.label("fB_strip");
    m.e.mov_r(R::rax, lcl(O_M0));
    m.e.mov_r(R::rcx, lcl(O_K0));
    m.label("fB_slp");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0);
    m.jcc(Cc::Le, "fB_striped");
    m.e.test_rm_imm32(OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Eq, "fB_step");
    m.jmp("fB_striped");
    m.label("fB_step");
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 1); // m >>= 1（固定一步）
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("fB_slp");
    m.label("fB_striped");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0);
    m.jcc(Cc::Ge, "fB_folded");
    // k<0：值 = m × 2^|k| —— 不折叠进 u64，直接左移入 u384 通道（E = m<<|k|，
    // k 置 0 → 后续 t/round_d/round_trips 通用；M5b-31，fltspec 孪生同构）
    m.e.mov_rm_r(lcl(O_M), R::rax); // m 先落槽（strip 环只在寄存器里；M5b-32）
    m.e.mov_r(R::rax, R::rcx);
    m.e.neg_rm(OpRm::Reg(R::rax)); // |k|
    m.e.mov_rm_r(lcl(O_E2), R::rax); // |k| 传参（f_big_hi 入口约定）
                                     // |k| ≤ 127 → u384 快通道（flt_shl 字移位窗 w∈{0,1}）；超窗 → M8 BigObj 通道
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 127);
    m.jcc(Cc::A, "f_big_hi");
    flt_store_u64(m, O_E, O_M);
    flt_shl(m, O_E, "F");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx)); // k=0
    m.e.mov_rm_r(lcl(O_K), R::rcx);
    m.jmp("f_t_init");
    m.label("fB_folded");
    m.e.mov_rm_r(lcl(O_M), R::rax); // m 落槽（k≥0 臂——M5b-36：M5b-31 挪槽时漏此臂，
                                    // k>0 全走垃圾尾数 ⇒ 3.14 等一律内部错误）
    m.e.mov_rm_r(lcl(O_K), R::rcx);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0);
    m.jcc(Cc::Ne, "f_frac");
    // k==0 恒整值（m ≤ 2^53，int_to_buf 域内）：一律快路径（M5b-30）
    m.jmp("f_fast0");
    m.label("f_fast0");
    m.e.mov_r_imm32(R::r11, 0); // len 累计
    m.e.mov_r(R::r10, lcl(O_SIGN));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_fast");
    m.e.mov_r_imm32(R::rax, b'-' as i32);
    m.e.mov_rm8_r8(mem(R::r15, 0), R::rax);
    m.e.mov_r_imm32(R::r11, 1);
    m.label("f_fast");
    m.e.mov_r(R::rdi, lcl(O_M));
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, O_TMP + 32)); // TMP 区排他尾（向下写）
    m.call("rt_int_to_buf");
    m.e.mov_r(R::r9, R::rax); // len——rt_memcpy 不碰 r9
    m.e.lea_r_m(R::r10, Mem::disp(R::rbp, O_TMP + 32));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rax); // 起点
    m.e.mov_r(R::rsi, R::r10);
    m.e.mov_r(R::rdi, R::r15);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r11);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r11), R::r9);
    m.e.mov_r(R::rax, R::r11);
    m.jmp("f_ret");
    m.label("f_frac");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 142);
    m.jcc(Cc::Le, "f_general");
    m.jmp("f_big_lo"); // k>142：M8 BigObj 通道（MSG_SMALL 随收官退役）

    // ── B2. M8 BigObj 通道（§13.9 施工图兑现）：小端 k>142 与大端 |k|>127 汇入。
    // E = 5^k×m（k 保留）或 2^|k|×m（k 置 0）；十进制/round_d/round_trips/摆位
    // 全走 BigObj emitter 族——fltspec::fmt_big_channel 逐步同构（约 749 位上限）。
    m.label("f_big_hi");
    // E = 2^|k| × m；k := 0（|k| 已在 O_E2、m 在 O_M）。
    // 房规（M8-1）：r10/r11 易失（rt_str_new 以 r10 中转常数）——跨调用持指针一律走槽。
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, lcl(O_E2)); // |k|
    m.call("rt_pow_bin"); // rax = 2^|k|
    m.e.mov_rm_r(lcl(O_E2), R::rax); // 幂驻槽（|k| 已消费）
    m.e.mov_r(R::rdi, lcl(O_M)); // m 值
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, lcl(O_E2));
    m.call("rt_big_mul"); // rax = E
    m.e.mov_rm_r(lcl(O_E2), R::rax); // E 指针驻槽
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(lcl(O_K), R::rcx); // 大端：k := 0（round_d 的 j 起算）
    m.jmp("f_big_go");
    m.label("f_big_lo");
    // E = 5^k × m（k 保留在 O_K）
    m.e.mov_r_imm32(R::rdi, 5);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, lcl(O_K)); // k
    m.call("rt_pow_bin"); // rax = 5^k
    m.e.mov_rm_r(lcl(O_L), R::rax); // 幂暂驻 O_L（round_trips 前重新装）
    m.e.mov_r(R::rdi, lcl(O_M)); // m 值
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, lcl(O_L));
    m.call("rt_big_mul");
    m.e.mov_rm_r(lcl(O_E2), R::rax); // E 指针（k 保留在 O_K）
    m.label("f_big_go");
    // E → 十进制串 → 逆序数字数组（低位在前，O_DIGB；t → O_T）
    m.e.mov_r(R::rdi, lcl(O_E2));
    m.call("rt_big_to_str"); // rax = StrObj*（E 恒正，无符号）
    m.e.mov_r(R::r10, mem(R::rax, 8)); // t = len
    m.e.mov_rm_r(lcl(O_T), R::r10);
    m.e.lea_r_m(R::r9, Mem::disp(R::rbp, O_DIGB)); // dst 游标
    m.e.lea_r_m(R::r11, Mem::disp(R::rax, 16)); // bytes
    m.e.alu_r_rm(AluOp::Add, R::r11, OpRm::Reg(R::r10)); // 尾后
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // al 字节通道：高 56 位恒 0
    m.label("f_big_cp");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_big_cpd");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 1);
    m.e.mov_r8_rm8(R::rax, mem(R::r11, 0)); // al = ASCII
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), b'0' as i8); // 位元 ≥0x30 无借位
    m.e.mov_rm8_r8(mem(R::r9, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_big_cp");
    m.label("f_big_cpd");
    // d 循环（round_d_big + round_trips_big，fltspec 同律同序）
    m.e.mov_r_imm32(R::r10, 1);
    m.e.mov_rm_r(lcl(O_D), R::r10);
    m.label("f_big_dlp");
    m.e.mov_r(R::r10, lcl(O_D));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 18);
    m.jcc(Cc::Ae, "f_die_int"); // d=17 数学必往返——防御（孪生 FltErr::Internal）
    m.e.mov_r(R::r10, lcl(O_T));
    m.e.mov_r(R::rax, lcl(O_D));
    m.e.alu_r_rm(AluOp::Cmp, R::r10, OpRm::Reg(R::rax));
    m.jcc(Cc::Le, "f_big_sm"); // t ≤ d
                               // cut = t − d → O_SCR；kept = fold digits[t−1 .. cut]
    m.e.alu_r_rm(AluOp::Sub, R::r10, OpRm::Reg(R::rax));
    m.e.mov_rm_r(lcl(O_SCR), R::r10);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // kept
    m.e.mov_r(R::r9, lcl(O_T));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1); // i = t−1
    m.e.mov_r(R::r11, lcl(O_SCR)); // 下界 cut
    m.e.mov_r_imm32(R::r8, 10);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, O_DIGB)); // DIGB 基址（rsi 循环内专职）
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rcx), R::rcx); // cl 字节通道清高位（M8-3：mov_r8_rm8 不动高 56 位，残值混入 kept）
    m.label("f_big_fold");
    m.e.alu_r_rm(AluOp::Cmp, R::r9, OpRm::Reg(R::r11));
    m.jcc(Cc::Lt, "f_big_foldd");
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r8)); // kept ×10（≤17 位不溢 u64）
    m.e.mov_r(R::rdx, R::rsi);
    m.e.alu_r_rm(AluOp::Add, R::rdx, OpRm::Reg(R::r9)); // &DIGB[i]
    m.e.mov_r8_rm8(R::rcx, mem(R::rdx, 0)); // DIGB[i]
    m.e.alu_r_rm(AluOp::Add, R::rax, OpRm::Reg(R::rcx));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.jmp("f_big_fold");
    m.label("f_big_foldd");
    // dropped = DIGB[cut−1]（t>d ⇒ cut ≥ 1）；≥5 即上（Rust Display 同形）
    m.e.mov_r(R::rdx, R::rsi);
    m.e.alu_r_rm(AluOp::Add, R::rdx, OpRm::Reg(R::r11));
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rcx), R::rcx); // 清高位（M8-3 同源）
    m.e.mov_r8_rm8(R::rcx, mem(R::rdx, -1)); // DIGB[cut−1]
    m.e.mov_rm_r(lcl(O_N), R::rax); // kept
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.alu_r_rm(AluOp::Sub, R::r10, lcl(O_K)); // j = cut − k
    m.e.mov_rm_r(lcl(O_J), R::r10);
    // 判 dropped 的旗必须在最后一条改旗指令之后（D303：Sub 曾覆盖 cmp 旗）
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 5);
    m.jcc(Cc::B, "f_big_dn5");
    // 进位侧为最近：near = kept+1，other = kept
    m.e.mov_r(R::r10, lcl(O_N));
    m.e.mov_rm_r(lcl(O_N2), R::r10);
    m.e.mov_r(R::r10, lcl(O_J));
    m.e.mov_rm_r(lcl(O_J2), R::r10);
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_N), R::rax);
    m.jmp("f_big_norm");
    m.label("f_big_dn5");
    // 截断侧为最近：near = kept，other = kept+1
    m.e.mov_r(R::r10, lcl(O_J));
    m.e.mov_rm_r(lcl(O_J2), R::r10);
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_N2), R::rax);
    m.jmp("f_big_norm");
    m.label("f_big_sm"); // t ≤ d：n = fold 全部、j = −k
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r(R::r9, lcl(O_T));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.e.mov_r_imm32(R::r11, 0);
    m.e.mov_r_imm32(R::r8, 10);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, O_DIGB)); // DIGB 基址
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rcx), R::rcx); // 清高位（M8-3 同源）
    m.label("f_big_folds");
    m.e.alu_r_rm(AluOp::Cmp, R::r9, OpRm::Reg(R::r11));
    m.jcc(Cc::Lt, "f_big_folds_d");
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r8));
    m.e.mov_r(R::rdx, R::rsi);
    m.e.alu_r_rm(AluOp::Add, R::rdx, OpRm::Reg(R::r9)); // &DIGB[i]
    m.e.mov_r8_rm8(R::rcx, mem(R::rdx, 0));
    m.e.alu_r_rm(AluOp::Add, R::rax, OpRm::Reg(R::rcx));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r9), 1);
    m.jmp("f_big_folds");
    m.label("f_big_folds_d");
    m.e.mov_rm_r(lcl(O_N), R::rax);
    m.e.mov_r(R::r10, lcl(O_K));
    m.e.neg_rm(OpRm::Reg(R::r10)); // j = −k
    m.e.mov_rm_r(lcl(O_J), R::r10);
    m.e.mov_r(R::r10, lcl(O_N));
    m.e.mov_rm_r(lcl(O_N2), R::r10);
    m.e.mov_r(R::r10, lcl(O_J));
    m.e.mov_rm_r(lcl(O_J2), R::r10);
    // f_big_norm：near 归一后先判；失败再装另一侧重判（D303 双候选）
    m.label("f_big_norm");
    flt_norm(m, "C");
    flt_rt_big(m, "C", "f_big_out", "f_big_try2");
    m.label("f_big_try2");
    m.e.mov_r(R::rax, lcl(O_N2));
    m.e.mov_rm_r(lcl(O_N), R::rax);
    m.e.mov_r(R::rax, lcl(O_J2));
    m.e.mov_rm_r(lcl(O_J), R::rax);
    flt_norm(m, "D");
    flt_rt_big(m, "D", "f_big_out", "f_big_nx");
    m.label("f_big_nx");
    m.e.mov_r(R::rax, lcl(O_D));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_D), R::rax);
    m.jmp("f_big_dlp");
    // ── 摆位输出（place_point 同形；写 O_OUT → r15 缓冲，尾走 f_ret）──
    m.label("f_big_out");
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, O_OUT));
    m.e.mov_r(R::rax, lcl(O_SIGN));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "f_big_o1");
    m.e.mov_r_imm32(R::rax, b'-' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.label("f_big_o1");
    // itoa(n) → O_TMP 排他尾（向下写）
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, O_TMP + 31));
    m.e.mov_r_imm32(R::r8, 10);
    m.label("f_big_itoa");
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.div_rm(OpRm::Reg(R::r8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), b'0' as i8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdi), 1);
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rdx);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "f_big_itoa");
    m.e.lea_r_m(R::rdx, Mem::disp(R::rbp, O_TMP + 31));
    m.e.alu_r_rm(AluOp::Sub, R::rdx, OpRm::Reg(R::rdi));
    m.e.mov_rm_r(lcl(O_ND), R::rdx); // nd
    m.e.mov_rm_r(lcl(O_PTR), R::rdi); // digits 起点
    m.e.mov_r(R::rax, lcl(O_J));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "f_big_frac");
    // j ≥ 0：nd 位 + j 个 '0'
    m.e.mov_r(R::r10, lcl(O_ND));
    m.label("f_big_cp1");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_big_z1");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_big_cp1");
    m.label("f_big_z1");
    m.e.mov_r(R::r10, R::rax); // rax 仍为 j
    m.label("f_big_zl1");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_big_w");
    m.e.mov_r_imm32(R::rax, b'0' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_big_zl1");
    // j < 0：p = nd + j
    m.label("f_big_frac");
    m.e.mov_r(R::r10, lcl(O_ND));
    m.e.alu_r_rm(AluOp::Add, R::r10, OpRm::Reg(R::rax));
    m.e.mov_rm_r(lcl(O_SCR), R::r10); // pp
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 0);
    m.jcc(Cc::Gt, "f_big_mid");
    // p ≤ 0："0." + (−p) 个 '0' + nd 位（p==0 零环自空转）
    m.e.mov_r_imm32(R::rax, b'0' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.mov_r_imm32(R::rax, b'.' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.neg_rm(OpRm::Reg(R::r10));
    m.label("f_big_zl2");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_big_cp4");
    m.e.mov_r_imm32(R::rax, b'0' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_big_zl2");
    m.label("f_big_cp4");
    m.e.mov_r(R::r10, lcl(O_ND));
    m.label("f_big_cp5");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_big_w");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_big_cp5");
    // 中插点：前 p 位 + '.' + nd−p 位
    m.label("f_big_mid");
    m.e.mov_r(R::r11, lcl(O_SCR));
    m.label("f_big_cp2");
    m.e.test_rm_r(OpRm::Reg(R::r11), R::r11);
    m.jcc(Cc::Eq, "f_big_dot");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 1);
    m.jmp("f_big_cp2");
    m.label("f_big_dot");
    m.e.mov_r_imm32(R::rax, b'.' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.mov_r(R::r10, lcl(O_ND));
    m.e.mov_r(R::r11, lcl(O_SCR));
    m.e.alu_r_rm(AluOp::Sub, R::r10, OpRm::Reg(R::r11));
    m.label("f_big_cp3");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_big_w");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_big_cp3");
    m.label("f_big_w");
    m.e.mov_r(R::r9, R::rsi); // 尾后指针
    m.e.lea_r_m(R::rax, Mem::disp(R::rbp, O_OUT));
    m.e.alu_r_rm(AluOp::Sub, R::r9, OpRm::Reg(R::rax)); // len
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, R::r9);
    m.jmp("f_ret");

    // ── C. E = P5[k]×m；t = 位数 ──
    m.label("f_general");
    m.mov_r_sym(R::rsi, DataSym::P5);
    m.e.mov_r(R::rax, lcl(O_K));
    m.e.mov_r_imm32(R::r10, 48);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r10));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::rax);
    m.e.mov_r(R::rcx, lcl(O_M));
    flt_mul(m, O_E);
    m.label("f_t_init"); // k<0 臂（E 已 = m<<|k|）直入此
    m.e.mov_r_imm32(R::r10, 116);
    m.e.mov_rm_r(lcl(O_T), R::r10);
    m.label("f_t_lp");
    m.e.mov_r(R::r10, lcl(O_T));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 1);
    m.jcc(Cc::Le, "f_t_dn");
    m.mov_r_sym(R::rax, DataSym::P10);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.mov_r_imm32(R::r11, 48);
    m.e.imul_r_rm(R::r10, OpRm::Reg(R::r11));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_r(R::rsi, R::rax);
    flt_cmp3_ptr(m, O_E, "T"); // rax = E vs P10[t−1]
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Eq, "f_t_dec"); // E < P10[t−1] → 位数还能更短
    m.jmp("f_t_dn");
    m.label("f_t_dec");
    m.e.mov_r(R::r10, lcl(O_T));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.mov_rm_r(lcl(O_T), R::r10);
    m.jmp("f_t_lp");
    m.label("f_t_dn");

    // ── D. digits：E 原地逐 10^9 除出 9 位肢（fltspec digit_array 同构）──
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11)); // pos = 0
    m.label("f_dg_out");
    m.e.mov_r(R::r10, lcl(O_T));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r10);
    m.jcc(Cc::Ge, "f_dg_dn");
    m.e.mov_r_imm32(R::r9, 1_000_000_000);
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rdx), R::rdx); // rem = 0
    for w in (0..6).rev() {
        m.e.mov_r(R::rax, lcl(O_E + w * 8));
        m.e.div_rm(OpRm::Reg(R::r9));
        m.e.mov_rm_r(lcl(O_E + w * 8), R::rax);
    }
    m.e.mov_r(R::r10, R::rdx); // cur_r = 余数
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rcx), R::rcx); // i = 0
    m.label("f_dg_in");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 9);
    m.jcc(Cc::Ge, "f_dg_out");
    m.e.mov_r(R::rax, lcl(O_T));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::rax);
    m.jcc(Cc::Ge, "f_dg_out");
    m.e.mov_r(R::rax, R::r10);
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rdx), R::rdx);
    m.e.mov_r_imm32(R::r8, 10);
    m.e.div_rm(OpRm::Reg(R::r8));
    m.e.mov_r(R::r10, R::rax);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, O_DIG));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r11);
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("f_dg_in");
    m.label("f_dg_dn");

    // ── E. d 循环：round_d 双候选 + round_trips（D303 全域边界/双候选）──
    m.e.mov_r_imm32(R::r10, 1);
    m.e.mov_rm_r(lcl(O_D), R::r10);
    m.label("f_d_lp");
    m.e.mov_r(R::r10, lcl(O_D));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 18);
    m.jcc(Cc::Ae, "f_die_int");
    // round_d：kept（截断侧）与进位侧同时备好——最近侧先试（pick_d 同律同序）
    m.e.mov_r(R::r10, lcl(O_T));
    m.e.mov_r(R::rax, lcl(O_D));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::rax);
    m.jcc(Cc::Le, "f_rd_sm");
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rax); // cut = t−d
    m.e.mov_rm_r(lcl(O_SCR), R::r10);
    m.e.mov_r(R::rax, lcl(O_T));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_TM), R::rax); // t−1
    flt_fold(m, O_TM, Some(O_SCR), "K"); // kept = fold(t−1 .. cut)
    m.e.mov_rm_r(lcl(O_N), R::rax);
    m.e.mov_r(R::rax, lcl(O_SCR));
    m.e.alu_r_rm(AluOp::Sub, R::rax, lcl(O_K)); // j = cut − k
    m.e.mov_rm_r(lcl(O_J), R::rax);
    // dropped = DIG[cut−1]；≥5 → near=kept+1（other=kept），否则 near=kept（other=kept+1）
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, O_DIG));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10);
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rdx), R::rdx);
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rdx), 5);
    m.jcc(Cc::B, "f_rd_dn5");
    // 进位侧为最近：near = kept+1，other = kept
    m.e.mov_r(R::r10, lcl(O_N));
    m.e.mov_rm_r(lcl(O_N2), R::r10); // other
    m.e.mov_r(R::r10, lcl(O_J));
    m.e.mov_rm_r(lcl(O_J2), R::r10);
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_N), R::rax); // near
    m.jmp("f_norm");
    m.label("f_rd_dn5");
    // 截断侧为最近：near = kept，other = kept+1
    m.e.mov_r(R::r10, lcl(O_J));
    m.e.mov_rm_r(lcl(O_J2), R::r10);
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_N2), R::rax); // other
    m.jmp("f_norm");
    m.label("f_rd_sm");
    m.e.mov_r(R::rax, lcl(O_T));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_TM), R::rax); // t−1
    flt_fold(m, O_TM, None, "S"); // n = fold(t−1 .. 0)
    m.e.mov_rm_r(lcl(O_N), R::rax);
    m.e.mov_r(R::rax, lcl(O_K));
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.e.mov_rm_r(lcl(O_J), R::rax);
    m.e.mov_r(R::r10, lcl(O_N));
    m.e.mov_rm_r(lcl(O_N2), R::r10);
    m.e.mov_r(R::r10, lcl(O_J));
    m.e.mov_rm_r(lcl(O_J2), R::r10);
    // f_norm：near 归一后先判；失败再装另一侧重判（D303 双候选）
    m.label("f_norm");
    flt_norm(m, "A");
    flt_rt(m, "A", "f_out", "f_try2");
    m.label("f_try2");
    m.e.mov_r(R::rax, lcl(O_N2));
    m.e.mov_rm_r(lcl(O_N), R::rax);
    m.e.mov_r(R::rax, lcl(O_J2));
    m.e.mov_rm_r(lcl(O_J), R::rax);
    flt_norm(m, "B");
    flt_rt(m, "B", "f_out", "f_nx");
    m.label("f_nx");
    m.e.mov_r(R::rax, lcl(O_D));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(lcl(O_D), R::rax);
    m.jmp("f_d_lp");
    m.label("f_die_int");
    flt_die(m, MSG_FLT_INTERNAL);

    // ── F. 输出：sign + itoa(n) + 摆位 ──
    m.label("f_out");
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, O_BUF));
    m.e.mov_r(R::rax, lcl(O_SIGN));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "f_o1");
    m.e.mov_r_imm32(R::rax, b'-' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.label("f_o1");
    m.e.mov_r(R::rax, lcl(O_N));
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbp, O_TMP + 31));
    m.e.mov_r_imm32(R::r8, 10);
    m.label("f_itoa");
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rdx), R::rdx);
    m.e.div_rm(OpRm::Reg(R::r8));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), b'0' as i8);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdi), 1);
    m.e.mov_rm8_r8(mem(R::rdi, 0), R::rdx);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "f_itoa");
    m.e.lea_r_m(R::rdx, Mem::disp(R::rbp, O_TMP + 31));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::rdi);
    m.e.mov_rm_r(lcl(O_ND), R::rdx); // nd
    m.e.mov_rm_r(lcl(O_PTR), R::rdi); // digits 起点
    m.e.mov_r(R::rax, lcl(O_J));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "f_o_frac");
    // j ≥ 0：拷 nd 位 + j 个 '0'
    m.e.mov_r(R::r10, lcl(O_ND));
    m.label("f_cp1");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_z1");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_cp1");
    m.label("f_z1");
    m.e.mov_r(R::r10, R::rax); // rax 仍为 j
    m.label("f_zl1");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_w");
    m.e.mov_r_imm32(R::rax, b'0' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_zl1");
    // j < 0：p = nd + j
    m.label("f_o_frac");
    m.e.mov_r(R::r10, lcl(O_ND));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rax);
    m.e.mov_rm_r(lcl(O_SCR), R::r10);
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r10), 0);
    m.jcc(Cc::Gt, "f_o_mid");
    // 前导零形："0." + (−p) 个 '0' + nd 位
    m.e.mov_r_imm32(R::rax, b'0' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.mov_r_imm32(R::rax, b'.' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.mov_r(R::r10, lcl(O_SCR));
    m.e.neg_rm(OpRm::Reg(R::r10));
    m.label("f_zl2");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_cp4");
    m.e.mov_r_imm32(R::rax, b'0' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_zl2");
    m.label("f_cp4");
    m.e.mov_r(R::r10, lcl(O_ND));
    m.label("f_cp5");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_w");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_cp5");
    // 中插点形：前 p 位 + '.' + 余 nd−p 位
    m.label("f_o_mid");
    m.e.mov_r(R::r11, lcl(O_SCR));
    m.label("f_cp2");
    m.e.test_rm_r(OpRm::Reg(R::r11), R::r11);
    m.jcc(Cc::Eq, "f_dot");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r11), 1);
    m.jmp("f_cp2");
    m.label("f_dot");
    m.e.mov_r_imm32(R::rax, b'.' as i32);
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.mov_r(R::r10, lcl(O_ND));
    m.e.mov_r(R::r11, lcl(O_SCR));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::r11);
    m.label("f_cp3");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "f_w");
    m.e.mov_r8_rm8(R::rdx, mem(R::rdi, 0));
    m.e.mov_rm8_r8(mem(R::rsi, 0), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.jmp("f_cp3");
    m.label("f_w");
    m.e.mov_r(R::r9, R::rsi); // 尾后指针
    m.e.lea_r_m(R::rax, Mem::disp(R::rbp, O_BUF));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r9), R::rax); // len
    m.e.mov_r(R::rdi, R::r15);
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdx, R::r9);
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, R::r9);
    m.label("f_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), FLT_FRAME + 8);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_strcmp(rdi=a StrObj*, rsi=b StrObj*) → rax=−1/0/1（逐字节；UTF-8 字节序
/// ＝码点序——D038 运算符码点序的原生兑现，VM 的 String::cmp 同为字节序）。
/// leaf：只碰 rax/rcx/rdx/r8–r11。
fn emit_strcmp(m: &mut Em) {
    m.label("rt_strcmp");
    m.e.mov_r(R::r8, mem(R::rdi, 8)); // la
    m.e.mov_r(R::r9, mem(R::rsi, 8)); // lb
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 16); // pa
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), 16); // pb
                                                        // r10 = min(la, lb)
    m.e.mov_r(R::r10, R::r8);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r10), R::r9);
    m.jcc(Cc::Be, "sc_m");
    m.e.mov_r(R::r10, R::r9);
    m.label("sc_m");
    m.e.mov_r_imm32(R::r11, 0); // i
    m.label("sc_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r11), R::r10);
    m.jcc(Cc::Ae, "sc_pfx");
    // ca = pa[i]
    m.e.mov_r(R::rcx, R::rdi);
    m.e.alu_r_rm(AluOp::Add, R::rcx, OpRm::Reg(R::r11));
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_r8_rm8(R::rax, mem(R::rcx, 0));
    // cb = pb[i]
    m.e.mov_r(R::rcx, R::rsi);
    m.e.alu_r_rm(AluOp::Add, R::rcx, OpRm::Reg(R::r11));
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rcx, 0));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::Eq, "sc_nx");
    // 首个不同字节定序（无符号——UTF-8 字节 0..255）
    m.e.mov_r_imm32(R::rax, 1);
    m.jcc(Cc::A, "sc_ret"); // ca > cb
    m.e.mov_r_imm32(R::rax, -1);
    m.jmp("sc_ret");
    m.label("sc_nx");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("sc_lp");
    // 前缀相等：比长度
    m.label("sc_pfx");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::r9);
    m.jcc(Cc::Eq, "sc_ret");
    m.e.mov_r_imm32(R::rax, 1);
    m.jcc(Cc::A, "sc_ret"); // la > lb
    m.e.mov_r_imm32(R::rax, -1);
    m.label("sc_ret");
    m.e.ret();
}

/// rt_print_flt(rdi = f64 位形)：rt_flt_to_buf + write（M1 起对外形态不变）
fn emit_print_flt(m: &mut Em) {
    m.label("rt_print_flt");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r15);
    // M8：全域浮点最长 ~345B（f_big BigObj 通道，5^1074 ≈ 749 位内插值 + 摆位）——
    // 缓冲 128B 曾被写穿（'0'×8 当返址 ret → 0x30303030 野跳），扩至 656B
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 656);
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -664)); // 缓冲头=rsp（M8：曾 −672 落 rsp 之下 8B，被 to_buf 的 push rbp 压穿）
    m.e.mov_r(R::r15, R::rsi);
    m.call("rt_flt_to_buf");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r(R::rsi, R::r15);
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_write");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 656);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_fmod_raw(rdi=x f64 位形, rsi=y f64 位形) → rax=纯 IEEE fmod 位形（D394 起
/// 为底层入口——rt_fmod 与 rt_floordiv 共用）；rt_fmod(rdi=x, rsi=y) → rax＝raw＋
/// 公共调整臂（M9a：浮点取余清偿——契约＝ops::floor_op 取余臂逐位：先 IEEE fmod
/// （结果恰可表示 ⇒ 正确实现逐位一致），后 r≠±0 且 sign(r)≠sign(y) → r+y
/// （floored，Guido））。算法＝尾数分解
/// （musl/Hacker's Delight 同族）：两数尾数当整数、对齐指数后整数取模——
/// R=(hx·2^s) mod hy 走「先 hx mod hy，再 s 次倍增-回减」（R<hy<2^53 ⇒ 单回减
/// 足矣）；指数差 <0 直接得 x；重规范化左移入 [2^52,2^53)、e'<−1022 走次正规
/// 右移（恰可表示 ⇒ 无失）。特形：y=±0→NaN（cgen div0 已拦，防御）；x=±0→返 x；
/// x=inf/NaN→NaN；y=NaN→NaN；y=±inf→fmod=x（异号 +y 奇性由调整臂与 VM 同构）。
/// 逐行蓝本＝fltspec::fmod_floor_spec 孪生（30 万随机差分对拍 ops::floor_op）；
/// NaN 取安静正形 0x7FF8…（载荷不可观测：== 恒假、打印归一「NaN」）。
/// 叶函数：clobber rax,rcx,rdx,r8–r11,x0,x1；rdi/rsi 只读。
fn emit_fmod(m: &mut Em) {
    m.label("rt_fmod_raw");
    // —— 特形一：y=±0 → NaN ——
    m.e.mov_r(R::rcx, R::rsi);
    m.e.mov_r_imm64(R::r10, 0x7FFF_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r10);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "fm_nan");
    // —— 特形二：x=±0 → 返 x（保号）——
    m.e.mov_r(R::rcx, R::rdi);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r10);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "fm_xzero");
    // —— 特形三：x=inf/NaN → NaN ——
    m.e.mov_r(R::rax, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 52);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), 0x7FF);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Eq, "fm_nan");
    // —— 特形四：y=inf/NaN ——
    m.e.mov_r(R::rdx, R::rsi);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 52);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rdx), 0x7FF);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rdx), 0x7FF);
    m.jcc(Cc::Ne, "fm_main");
    m.e.mov_r(R::rcx, R::rsi);
    m.e.mov_r_imm64(R::r11, 0x000F_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r11);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "fm_yinf"); // y=±inf：fmod=x（有限 x）
    m.jmp("fm_nan"); // y=NaN
                     // —— 主路径：尾数分解（孪生 fmod_bits_spec 逐行）——
    m.label("fm_main");
    m.e.mov_r(R::r8, R::rdi); // sx（0/1，保到出口）
    m.e.shr_rm_imm8(OpRm::Reg(R::r8), 63);
    m.e.mov_r(R::r9, R::rdi); // hx_raw
    m.e.mov_r(R::rax, R::r9);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 52);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rax), 0x7FF); // ex 场
    m.e.mov_r_imm64(R::r10, 0x000F_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::r9), R::r10);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "fm_ximpl");
    // x 次正规：左移规范化（k=clz−11；ex=−1011−clz）
    m.e.lzcnt_r_rm(R::rax, OpRm::Reg(R::r9));
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 11);
    m.e.shl_rm_cl(OpRm::Reg(R::r9));
    m.e.mov_r(R::r11, R::rax);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::r11), 1011);
    m.e.neg_rm(OpRm::Reg(R::r11));
    m.jmp("fm_xdone");
    m.label("fm_ximpl");
    m.e.mov_r_imm64(R::r10, 0x0010_0000_0000_0000); // 1<<52
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r9), R::r10); // 隐含位
    m.e.mov_r(R::r11, R::rax); // ex（无偏＝场−1023）
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::r11), 1023);
    m.label("fm_xdone");
    // y 侧：hy_raw → r10、ey → rdx（rsi 原形保到调整臂）
    m.e.mov_r(R::r10, R::rsi);
    m.e.mov_r(R::rdx, R::r10);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 52);
    m.e.alu_rm_imm32(AluOp::And, OpRm::Reg(R::rdx), 0x7FF);
    m.e.mov_r_imm64(R::rax, 0x000F_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::r10), R::rax);
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Ne, "fm_yimpl");
    m.e.lzcnt_r_rm(R::rax, OpRm::Reg(R::r10));
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 11);
    m.e.shl_rm_cl(OpRm::Reg(R::r10));
    m.e.mov_r(R::rdx, R::rax); // ey（无偏＝−1011−clz）
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rdx), 1011);
    m.e.neg_rm(OpRm::Reg(R::rdx));
    m.jmp("fm_ydone");
    m.label("fm_yimpl");
    m.e.mov_r_imm64(R::rax, 0x0010_0000_0000_0000);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r10), R::rax);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rdx), 1023); // ey 无偏＝场−1023
    m.label("fm_ydone");
    // s = ex − ey；s<0 → |x|<|y| → 返 x
    m.e.mov_r(R::rcx, R::r11);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rcx), R::rdx);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::S, "fm_lt");
    // R = hx mod hy（至多一减）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::r10);
    m.jcc(Cc::B, "fm_r0");
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r9), R::r10);
    m.label("fm_r0");
    // s 次「倍增-回减」
    m.label("fm_lp");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "fm_rfin");
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 1);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::r10);
    m.jcc(Cc::B, "fm_ns");
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r9), R::r10);
    m.label("fm_ns");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("fm_lp");
    m.label("fm_rfin");
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Eq, "fm_zero"); // R==0 → ±0（x 号）
                              // 重规范化：k=clz−11；e'=ey−k；e'<−1022 → 次正规
    m.e.lzcnt_r_rm(R::rax, OpRm::Reg(R::r9));
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 11);
    m.e.mov_r(R::r11, R::rdx);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r11), R::rcx);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r11), -1022);
    m.jcc(Cc::Lt, "fm_den");
    // 正规：R<<k 入 [2^52,2^53) → 剥隐含位 → 指数场 (e'+1023)<<52
    m.e.shl_rm_cl(OpRm::Reg(R::r9));
    m.e.mov_r_imm64(R::rax, 0x000F_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::r9), R::rax);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::r11), 1023);
    m.e.shl_rm_imm8(OpRm::Reg(R::r11), 52);
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 63);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r11);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r9);
    m.jmp("fm_out");
    m.label("fm_den");
    // 次正规：m = R·2^(ey+1022)（恰可表示 ⇒ 移位无失）
    m.e.mov_r(R::rcx, R::rdx);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rcx), 1022);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::S, "fm_dr");
    m.e.shl_rm_cl(OpRm::Reg(R::r9));
    m.jmp("fm_db");
    m.label("fm_dr");
    m.e.neg_rm(OpRm::Reg(R::rcx));
    m.e.shr_rm_cl(OpRm::Reg(R::r9));
    m.label("fm_db");
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 63);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r9);
    m.jmp("fm_out");
    m.label("fm_zero");
    m.e.mov_r(R::rax, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 63);
    m.jmp("fm_out");
    m.label("fm_xzero");
    m.e.mov_r(R::rax, R::rdi);
    m.jmp("fm_out");
    m.label("fm_yinf");
    m.e.mov_r(R::rax, R::rdi);
    m.jmp("fm_out");
    m.label("fm_lt");
    m.e.mov_r(R::rax, R::rdi); // |x|<|y|：fmod=x（保号）
    m.jmp("fm_out");
    m.label("fm_nan");
    m.e.mov_r_imm64(R::rax, 0x7FF8_0000_0000_0000);
    m.label("fm_out");
    m.e.ret();
    // —— 薄入口：纯 fmod＋公共调整臂（ops::floor_op 取余尾）：r≠±0 且 sign(r)≠sign(y) → r+y；
    //    r==±0 → 零号取 y（D396；蓝本 CPython float_rem 的 copysign(0, wx)——清 r 的符号位、
    //    或上 y 的符号位；孪生 fltspec::fmod_floor_spec 零分支逐指令同构）——
    m.label("rt_fmod");
    m.call("rt_fmod_raw"); // rax = fmod(x,y)（叶：rdi/rsi 只读——调整臂仍取 rsi）
    m.label("fm_adj");
    m.e.mov_r(R::rcx, R::rax);
    m.e.mov_r_imm64(R::r10, 0x7FFF_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r10);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "fm_adj_zero"); // ±0：零号取除数（D396）
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 63);
    m.e.mov_r(R::rdx, R::rsi);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 63);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Eq, "fm_adj_out"); // 同号不调
    m.e.movq_x_r(X::x1, R::rsi);
    m.e.movq_x_r(X::x0, R::rax);
    m.e.addsd(X::x0, X::x1);
    m.e.movq_r_x(R::rax, X::x0);
    m.label("fm_adj_out");
    m.e.ret();
    m.label("fm_adj_zero"); // r10 仍为 0x7FFF…（上方已装）
    m.e.mov_r_imm64(R::rcx, 0x8000_0000_0000_0000);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::rsi); // y 的符号位
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::r10); // 清 r 的符号位
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.e.ret();
}

/// rt_floordiv(rdi=x f64 位形, rsi=y f64 位形) → rax=floor(x/y) 位形（D394）
/// 契约＝ops.rs float_floor_div 同构同序（蓝本 CPython `_float_div_mod`；孪生
/// fltspec::floordiv_spec）：m=rt_fmod_raw(x,y)；div=(x−m)/y；m≠±0 且 sign(m)≠sign(y)
/// → div−=1.0；div≠±0 → floor(div)，再「div−floor(div) > 0.5 → +1.0」吸附——div 是
/// 整值的浮点近似，可落在整值下方（`1.0 // 0.1`：div=8.999999999999998，floor 得 8，
/// 差近 1 → +1 得 9；旧 `(x/y).floor()` 因 x/y=10.000000000000002 而得 10）；
/// div==±0 → 带符零（sign(x) XOR sign(y)）。floor 内联：|div| 位形
/// ≥ 2^52（含 inf——商上溢原样出，inf−inf=NaN 不吸附，交调用方 chk）直通；否则
/// trunc 往返比对、负小数 trunc−1。r12=x、r13=y、r14=m（自存自恢复）；
/// 踩 rax/rcx/rdx/r10/xmm0–xmm2。
fn emit_floordiv(m: &mut Em) {
    m.label("rt_floordiv");
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.mov_r(R::r12, R::rdi); // x
    m.e.mov_r(R::r13, R::rsi); // y
    m.call("rt_fmod_raw"); // rax = m
    m.e.mov_r(R::r14, R::rax);
    // xmm0 = div = (x − m) / y
    m.e.movq_x_r(X::x0, R::r12);
    m.e.movq_x_r(X::x1, R::r14);
    m.e.subsd(X::x0, X::x1);
    m.e.movq_x_r(X::x1, R::r13);
    m.e.divsd(X::x0, X::x1);
    // 异号调整：m≠±0 且 sign(m)≠sign(y) → div −= 1.0
    m.e.mov_r(R::rcx, R::r14);
    m.e.mov_r_imm64(R::r10, 0x7FFF_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r10);
    m.jcc(Cc::Eq, "fdiv_adj_done"); // m==±0 不调
    m.e.mov_r(R::rcx, R::r14);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 63);
    m.e.mov_r(R::rdx, R::r13);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 63);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Eq, "fdiv_adj_done"); // 同号不调
    m.e.mov_r_imm64(R::r10, 0xBFF0_0000_0000_0000); // −1.0
    m.e.movq_x_r(X::x1, R::r10);
    m.e.addsd(X::x0, X::x1);
    m.label("fdiv_adj_done");
    m.e.movq_r_x(R::rax, X::x0); // div 位形
    // div==±0 → 带符零：sign(x) XOR sign(y)
    m.e.mov_r(R::rcx, R::rax);
    m.e.mov_r_imm64(R::r10, 0x7FFF_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r10);
    m.jcc(Cc::Ne, "fdiv_nonzero");
    m.e.alu_r_rm(AluOp::Xor, R::r12, OpRm::Reg(R::r13));
    m.e.shl_rm_imm8(OpRm::Reg(R::r12), 63);
    m.e.mov_r(R::rax, R::r12);
    m.jmp("fdiv_ret");
    m.label("fdiv_nonzero");
    // xmm1 = floor(div)：先置 div 本身（|div| ≥ 2^52 已整、或 inf——保留）
    m.e.movq_x_r(X::x1, R::rax);
    m.e.mov_r(R::rcx, R::rax);
    m.e.mov_r_imm64(R::r10, 0x7FFF_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r10);
    m.e.mov_r_imm64(R::r10, 0x4330_0000_0000_0000); // 2^52
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r10);
    m.jcc(Cc::Ae, "fdiv_out");
    m.e.cvttsd2si(R::rdx, X::x0);
    m.e.cvtsi2sd(X::x1, R::rdx); // xmm1 = trunc(div)
    m.e.ucomisd(X::x0, X::x1);
    m.jcc(Cc::Ae, "fdiv_snap"); // div ≥ trunc：floor = trunc
    m.e.mov_r_imm64(R::r10, 0x3FF0_0000_0000_0000); // 1.0
    m.e.movq_x_r(X::x2, R::r10);
    m.e.subsd(X::x1, X::x2); // 负小数：trunc − 1
    m.label("fdiv_snap");
    // 吸附：div − floor(div) > 0.5 → floor += 1.0
    m.e.subsd(X::x0, X::x1); // xmm0 = div − floor
    m.e.mov_r_imm64(R::r10, 0x3FE0_0000_0000_0000); // 0.5
    m.e.movq_x_r(X::x2, R::r10);
    m.e.ucomisd(X::x0, X::x2);
    m.jcc(Cc::Be, "fdiv_out"); // ≤0.5 或无序不吸
    m.e.mov_r_imm64(R::r10, 0x3FF0_0000_0000_0000); // 1.0
    m.e.movq_x_r(X::x2, R::r10);
    m.e.addsd(X::x1, X::x2);
    m.label("fdiv_out");
    m.e.movq_r_x(R::rax, X::x1);
    m.label("fdiv_ret");
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.ret();
}

/// rt_big_shl(rdi=BigObj*, rsi=位数 k) → rax=新 BigObj*（幅值左移 k 位，sign 照抄，
/// norm 形；n==0 或 k==0 → 返回原对象）。D395 整数真除的定点化原语（rt_div_exact）。
/// 帧：rbp＋rbx/r12–r15；局部 [rbp-48]=n、[rbp-56]=新肢数（保守——顶肢为零再削）、
/// [rbp-64]=sign；分配走 rt_str_new（16B 头＋肢区）。
/// 踩 rax/rcx/rdx/rsi/rdi/r8–r11。
fn emit_big_shl(m: &mut Em) {
    m.label("rt_big_shl");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 32);
    m.e.mov_r(R::r12, R::rdi); // a
    m.e.mov_r(R::r13, R::rsi); // k
    m.e.mov_r32_rm32(R::rcx, mem(R::r12, BIG_N)); // n
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bs_self");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "bs_self");
    m.e.mov_rm_r(mem(R::rbp, -48), R::rcx); // n
    m.e.mov_r(R::r14, R::r13);
    m.e.shr_rm_imm8(OpRm::Reg(R::r14), 5); // 肢移
    m.e.mov_r(R::r15, R::r13);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::r15), 31); // 位移
    m.e.mov_r(R::rdi, R::rcx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r14);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1); // 新肢数（保守）
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdi);
    m.e.mov_r(R::rax, mem(R::r12, BIG_SIGN));
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // sign
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax); // bytes
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    // 低「肢移」个肢清零（rcx 计数、r8 恒零）
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.label("bs_zl");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r14);
    m.jcc(Cc::Ae, "bs_zd");
    m.e.mov_r(R::rdx, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rbx);
    m.e.mov_rm32_r32(mem(R::rdx, 0), R::r8);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("bs_zl");
    m.label("bs_zd");
    // 主循环：cl=位移、r8=进位、r11=i
    m.e.mov_r(R::rcx, R::r15);
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8));
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11));
    m.label("bs_lp");
    m.e.alu_rm_r(AluOp::Cmp, mem(R::rbp, -48), R::r11);
    m.jcc(Cc::Be, "bs_hi"); // n ≤ i（比式 rm=n、reg=i——出口条件随操作数次序）
    m.e.mov_r(R::rdx, R::r11);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::r12);
    m.e.mov_r32_rm32(R::r9, mem2(R::rdx, BIG_LIMBS));
    m.e.mov_r(R::r10, R::r9);
    m.e.shl_rm_cl(OpRm::Reg(R::r10));
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r10), R::r8);
    m.e.mov_r(R::rdx, R::r11);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rbx);
    m.e.mov_rm32_r32(mem(R::rdx, 0), R::r10);
    m.e.shr_rm_imm8(OpRm::Reg(R::r10), 32);
    m.e.mov_r(R::r8, R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r11), 1);
    m.jmp("bs_lp");
    m.label("bs_hi");
    // 顶肢＝末次进位（位移为零时恒零——削肢）
    m.e.mov_r(R::rdx, mem(R::rbp, -48));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rbx);
    m.e.mov_rm32_r32(mem(R::rdx, 0), R::r8);
    m.e.test_rm_r(OpRm::Reg(R::r8), R::r8);
    m.jcc(Cc::Ne, "bs_done");
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.label("bs_done");
    m.e.lea_r_m(R::rax, Mem::disp(R::rbx, -16));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
    m.label("bs_self");
    m.e.mov_r(R::rax, R::r12);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 32);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_div_exact(rdi=a 载荷, rsi=a tag, rdx=b 载荷, rcx=b tag) → xmm0=a/b 的 f64（D395）
/// 契约＝ops.rs int_true_div 同构同序（蓝本 CPython long_true_divide 的语义——按精确
/// 商半偶舍入到最近 f64）：INT 现转 BigObj；A==0 → ±0（号＝sign(A)^sign(B)）；
/// e=bitlen(A)−bitlen(B)，`A<<max(0,−e) < B<<max(0,e)` 则 e−=1（2^e ≤ A/B < 2^(e+1)）；
/// e≥1024 → 浮点结果溢出；e<−1075 → ±0；e<−1022（次正规）divmod(A<<1074, B)；
/// e≤52 divmod(A<<(52−e), B)；否则 divmod(A, B<<(e−52))——商恒落 53 位格点；
/// 「2×余数 对 有效除数 D」半偶舍入；进位 2^53 → 商 2^52、e+1（再越 1024 即溢出）。
/// 小整数快路不在此（选择器内联：|a|、|b| ≤ 2^53 时 IEEE 除法即正确舍入）。
/// B==0 → 除以零（防御——选择器 div0 先查）。帧：rbp＋r12–r15，局部
/// [rbp-48..-72]=入参、-80=A、-88=B、-96=号、-104=D、-112=次正规旗、-120=q；
/// r12=e、r13=位数、r14=商格点值、r15=舍入比较。
fn emit_div_exact(m: &mut Em) {
    m.label("rt_div_exact");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 96);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rdi); // a 载荷
    m.e.mov_rm_r(mem(R::rbp, -56), R::rsi); // a tag
    m.e.mov_rm_r(mem(R::rbp, -64), R::rdx); // b 载荷
    m.e.mov_rm_r(mem(R::rbp, -72), R::rcx); // b tag
    m.e.mov_r(R::rax, mem(R::rbp, -56));
    m.e.mov_r_imm64(R::rcx, TAG_INT);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Eq, "dx_a_int");
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax); // A
    m.jmp("dx_b");
    m.label("dx_a_int");
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax);
    m.label("dx_b");
    m.e.mov_r(R::rax, mem(R::rbp, -72));
    m.e.mov_r_imm64(R::rcx, TAG_INT);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Eq, "dx_b_int");
    m.e.mov_r(R::rax, mem(R::rbp, -64));
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // B
    m.jmp("dx_have");
    m.label("dx_b_int");
    m.e.mov_r(R::rdi, mem(R::rbp, -64));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax);
    m.label("dx_have");
    // 号 = sign(A) ^ sign(B)
    m.e.mov_r(R::rax, mem(R::rbp, -80));
    m.e.mov_r(R::rax, mem(R::rax, BIG_SIGN));
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.alu_r_rm(AluOp::Xor, R::rax, mem(R::rcx, BIG_SIGN));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax);
    // B==0 → 除以零（防御）
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rcx, BIG_N), 0);
    m.jcc(Cc::Ne, "dx_bn");
    die_static(m, MSG_DIV0);
    m.label("dx_bn");
    // A==0 → ±0
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rcx, BIG_N), 0);
    m.jcc(Cc::Eq, "dx_zero");
    // e = bitlen(A) − bitlen(B)
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.call("rt_big_bitlen");
    m.e.mov_r(R::r12, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.call("rt_big_bitlen");
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r12), R::rax);
    // 定 e：cmp(A<<max(0,−e), B<<max(0,e)) < 0 → e−1
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::S, "dx_neg");
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, R::r12);
    m.call("rt_big_shl");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.call("rt_mag_cmp");
    m.jmp("dx_cmp");
    m.label("dx_neg");
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r(R::rsi, R::r12);
    m.e.neg_rm(OpRm::Reg(R::rsi));
    m.call("rt_big_shl");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -88));
    m.call("rt_mag_cmp");
    m.label("dx_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ge, "dx_e");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r12), 1);
    m.label("dx_e");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 1024);
    m.jcc(Cc::Ge, "dx_ovf");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), -1075);
    m.jcc(Cc::Lt, "dx_zero");
    m.e.mov_r_imm32(R::r13, 0);
    m.e.mov_rm_r(mem(R::rbp, -112), R::r13); // 次正规旗 = 0
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), -1022);
    m.jcc(Cc::Ge, "dx_norm");
    // 次正规：X = A<<1074；D = B
    m.e.mov_r_imm32(R::r13, 1);
    m.e.mov_rm_r(mem(R::rbp, -112), R::r13);
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r_imm32(R::rsi, 1074);
    m.call("rt_big_shl");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -88));
    m.call("rt_mag_divmod");
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_rm_r(mem(R::rbp, -104), R::rcx); // D = B（rcx 搬运——rax 仍是商指针）
    m.jmp("dx_qr");
    m.label("dx_norm");
    // 正规：t = 52 − e；t ≥ 0 → divmod(A<<t, B)；t < 0 → divmod(A, B<<(−t))
    m.e.mov_r_imm32(R::r13, 52);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r13), R::r12);
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::S, "dx_den");
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_big_shl");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -88));
    m.call("rt_mag_divmod");
    m.e.mov_r(R::rcx, mem(R::rbp, -88));
    m.e.mov_rm_r(mem(R::rbp, -104), R::rcx); // D = B（rcx 搬运——rax 仍是商指针）
    m.jmp("dx_qr");
    m.label("dx_den");
    m.e.neg_rm(OpRm::Reg(R::r13));
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_big_shl");
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax); // D = B<<(e−52)
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.call("rt_mag_divmod");
    m.label("dx_qr");
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax); // q
    // 舍入比较：2r 对 D
    m.e.mov_r(R::rdi, R::rdx); // r
    m.e.mov_r_imm32(R::rsi, 1);
    m.call("rt_big_shl");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -104));
    m.call("rt_mag_cmp");
    m.e.mov_r(R::r15, R::rax);
    // qv = q.limb1:q.limb0（q 至多 53 位——n ≤ 2）
    m.e.mov_r(R::rax, mem(R::rbp, -120));
    m.e.mov_r32_rm32(R::r14, mem(R::rax, BIG_LIMBS));
    m.e.mov_r32_rm32(R::rcx, mem(R::rax, BIG_N));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
    m.jcc(Cc::B, "dx_q1");
    m.e.mov_r32_rm32(R::rcx, mem2(R::rax, BIG_LIMBS + 4));
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r14), R::rcx);
    m.label("dx_q1");
    // 半偶：2r>D → +1；2r==D → 奇则 +1
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Lt, "dx_rounded");
    m.jcc(Cc::Gt, "dx_up");
    m.e.mov_r(R::rax, R::r14);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rax), 1);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r14), R::rax);
    m.jmp("dx_rounded");
    m.label("dx_up");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 1);
    m.label("dx_rounded");
    // 组装：号位
    m.e.mov_r(R::rax, mem(R::rbp, -96));
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 63);
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbp, -112), 0);
    m.jcc(Cc::Eq, "dx_nbits");
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r14); // 次正规：号 | qv
    m.jmp("dx_bits");
    m.label("dx_nbits");
    m.e.mov_r_imm64(R::rcx, 1u64 << 53);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r14), R::rcx);
    m.jcc(Cc::Ne, "dx_nc");
    m.e.mov_r_imm64(R::r14, 1u64 << 52); // 进位：商 2^52、e+1
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r12), 1);
    m.label("dx_nc");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r12), 1024);
    m.jcc(Cc::Ge, "dx_ovf");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::r12), 1023);
    m.e.shl_rm_imm8(OpRm::Reg(R::r12), 52);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r12);
    m.e.mov_r_imm64(R::rcx, 1u64 << 52);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r14), R::rcx);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r14);
    m.label("dx_bits");
    m.e.movq_x_r(X::x0, R::rax);
    m.jmp("dx_ret");
    m.label("dx_zero");
    m.e.mov_r(R::rax, mem(R::rbp, -96));
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 63);
    m.e.movq_x_r(X::x0, R::rax);
    m.label("dx_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 96);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
    m.label("dx_ovf");
    die_static(m, MSG_FLTOVF);
}

/// rt_pow(rdi=base i64, rsi=exp i64) → rax=tag, rdx=pay
/// 契约＝ops.rs pow Int^Int 臂逐条：负指数最先（powf 缓付 die）、0/1/−1 特例族、
/// est 围栏（bits×exp 为 128 位积——M5b-2 修：64×2^63 恒溢出 i64 致符号垃圾漏栏）、
/// rt_powf_int(rdi=底 f64 位形, rsi=指数幅值 u64) → xmm0=powf_int（M7：
/// 与 VM ops::powf_int 同构同序——acc=1.0；e>0 {e&1→acc*=base；base*=base；e>>=1}，
/// 同一算法 ⇒ 逐位一致；自举后无 libm 依赖，清偿「浮点乘方缓付」台账）
fn emit_powf_int(m: &mut Em) {
    m.label("rt_powf_int");
    m.e.movq_x_r(X::x1, R::rdi); // base
    m.e.mov_r_imm64(R::rax, 0x3FF0_0000_0000_0000); // 1.0 位形
    m.e.movq_x_r(X::x0, R::rax); // acc
    m.label("pfi_lp");
    m.e.test_rm_r(OpRm::Reg(R::rsi), R::rsi);
    m.jcc(Cc::Eq, "pfi_done");
    m.e.test_rm_imm32(OpRm::Reg(R::rsi), 1);
    m.jcc(Cc::Eq, "pfi_nomul");
    m.e.mulsd(X::x0, X::x1);
    m.label("pfi_nomul");
    m.e.mulsd(X::x1, X::x1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rsi), 1);
    m.jmp("pfi_lp");
    m.label("pfi_done");
    m.e.ret();
}

/// rt_powf_neg(rdi=底 f64 位形, rsi=指数幅值 u64 ≥ 1) → xmm0=base^(−e)
/// 契约＝ops.rs powf_neg 同构同序（D393）：r=rt_powf_int(base,e) 有限 → 1.0/r
/// （既有负指数结果逐位不变；r 下溢为 0 → inf，交调用方 chk 判溢出——VM 同构）；
/// r 上溢（指数域全 1——只可能是 |base|>1，真值 < 1）→ 看半指数 h=e>>1：
/// h 次幂也上溢 ⟹ 真值 ≤ DBL_MAX^(−2) ⟹ 带符零（底负且 e 奇 → −0）；否则
/// `p=1.0/rt_powf_int(base,h)`、`p*p / rt_powf_int(base, e&1)`——各步皆在正常数域。
/// 不递归（对半拆的递归在 e→2^63 时裂成指数多个叶子）。底与指数存 r12/r13
/// （自存自恢复——调用方 r12–r15 活值不损）；p*p 经栈槽跨末次调用存活；
/// 另踩 rax/rcx/rdi/rsi/xmm0/xmm1。
fn emit_powf_neg(m: &mut Em) {
    m.label("rt_powf_neg");
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.mov_r(R::r12, R::rdi); // base
    m.e.mov_r(R::r13, R::rsi); // e
    m.call("rt_powf_int"); // xmm0 = base^e（叶：只踩 rax/rsi/xmm0/xmm1）
    m.e.movq_r_x(R::rax, X::x0);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Eq, "pn_split");
    // 有限：倒数 1.0 / xmm0
    m.e.mov_r_imm64(R::rax, 0x3FF0_0000_0000_0000); // 1.0
    m.e.movq_x_r(X::x1, R::rax);
    m.e.divsd(X::x1, X::x0);
    m.e.movq_r_x(R::rax, X::x1);
    m.e.movq_x_r(X::x0, R::rax);
    m.jmp("pn_ret");
    m.label("pn_split");
    m.e.mov_r(R::rsi, R::r13);
    m.e.shr_rm_imm8(OpRm::Reg(R::rsi), 1); // h = e>>1
    m.e.mov_r(R::rdi, R::r12);
    m.call("rt_powf_int"); // xmm0 = base^h
    m.e.movq_r_x(R::rax, X::x0);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Eq, "pn_zero");
    // p = 1.0 / xmm0；xmm0 = p*p
    m.e.mov_r_imm64(R::rax, 0x3FF0_0000_0000_0000); // 1.0
    m.e.movq_x_r(X::x1, R::rax);
    m.e.divsd(X::x1, X::x0);
    m.e.movq_r_x(R::rax, X::x1);
    m.e.movq_x_r(X::x0, R::rax);
    m.e.mulsd(X::x0, X::x1);
    m.e.movq_r_x(R::rax, X::x0);
    m.e.push_r(R::rax); // p*p 入栈
    m.e.mov_r(R::rsi, R::r13);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rsi), 1); // e&1
    m.e.mov_r(R::rdi, R::r12);
    m.call("rt_powf_int"); // xmm0 = base^(e&1)
    m.e.pop_r(R::rcx);
    m.e.movq_x_r(X::x1, R::rcx);
    m.e.divsd(X::x1, X::x0); // p*p / base^(e&1)
    m.e.movq_r_x(R::rax, X::x1);
    m.e.movq_x_r(X::x0, R::rax);
    m.jmp("pn_ret");
    m.label("pn_zero");
    m.e.mov_r(R::rax, R::r12);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 63); // sign(base)
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::r13); // × (e&1)
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 63); // 符号位
    m.e.movq_x_r(X::x0, R::rax); // ±0.0
    m.label("pn_ret");
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.ret();
}

/// u32 域检查为死码保序（est 恒先炸——M5-2）、小快速幂 OF → rt_pow_bin 升格重算。
fn emit_pow(m: &mut Em) {
    m.label("rt_pow");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // base
    m.e.mov_rm_r(mem(R::rbp, -40), R::rsi); // 原指数（fast 循环会破坏 r13——升格自此重取）
    m.e.mov_r(R::r13, R::rsi); // exp
                               // —— M5-1：负指数最先（VM ops.rs 同序——0^(-1) 在 VM 走浮点溢出，非 0）——
                               // —— M7：负指数 → f64 快速幂倒数（与 VM powf_neg 同构逐位——D393 全幅幂上溢时改走半指数）——
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Ge, "pw_sp");
    m.e.cvtsi2sd(X::x1, R::r12); // 底 i64 → f64
    m.e.movq_r_x(R::rdi, X::x1);
    m.e.mov_r(R::rsi, R::r13);
    m.e.neg_rm(OpRm::Reg(R::rsi)); // 幅值（i64::MIN → 2^63，已验）
    m.call("rt_powf_neg"); // xmm0 = base^(−|e|)
    // chk：exponent 全 1（inf/NaN）→ 浮点结果溢出（VM chk 同构——0^-1 在此 die）
    m.e.movq_r_x(R::r10, X::x0);
    m.e.mov_r(R::rax, R::r10);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Ne, "pw_neg_ok");
    die_static(m, MSG_FLTOVF);
    m.label("pw_neg_ok");
    m.e.movq_r_x(R::rdx, X::x0);
    m.e.mov_r_imm32(R::rax, TAG_FLT as i32);
    m.jmp("pw_ret");
    m.label("pw_sp");
    // —— 特例族——
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Ne, "pw_b1");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32); // base==0
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Ne, "pw_ret");
    m.e.mov_r_imm32(R::rdx, 1); // 0^0
    m.jmp("pw_ret");
    m.label("pw_b1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), 1);
    m.jcc(Cc::Ne, "pw_bm1");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32); // 1^x = 1
    m.e.mov_r_imm32(R::rdx, 1);
    m.jmp("pw_ret");
    m.label("pw_bm1");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::r12), -1);
    m.jcc(Cc::Ne, "pw_e32");
    m.e.mov_r(R::rax, R::r13); // (−1)^exp：偶→1 奇→−1（借 −1 本体当奇值）
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r(R::rdx, R::r12); // −1（奇）
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "pw_ret");
    m.e.neg_rm(OpRm::Reg(R::rdx)); // 偶 → 1
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("pw_ret");
    // —— 指数域（M5-2：est 先于 u32——VM 同序）——
    m.label("pw_e32");
    // —— est_digits 围栏（VM 同式：bits(|base|)×exp/4 > 1e6 → 结果过大）——
    m.label("pw_est");
    m.e.mov_r(R::rcx, R::r12);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ge, "pw_abs");
    m.e.neg_rm(OpRm::Reg(R::rcx));
    m.label("pw_abs");
    // D112（回审 F3）：bits 计数曾从 64 倒数——得 64−bitlen 而非 bitlen
    // （2^65000 假拒、(10^10)^120000 假受，双向背离 VM ops.rs 真 bitlen）。
    // 改正数：|base| ∉ {0,1} 已被特例族拦截，此处 bitlen ≥ 2。
    m.e.mov_r_imm32(R::rax, 0); // bits 计数（移位循环——热路径免 lzcnt 依赖）
    m.label("pw_bit");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "pw_est2");
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 1);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.jmp("pw_bit");
    m.label("pw_est2");
    // 128 位积：rax(bits ≤ 64) × r13(exp < 2^63)——高 64 非零 → ≥2^64/4 恒超栏
    m.e.mul_rm(OpRm::Reg(R::r13));
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Ne, "pw_dst");
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 2); // /4
    m.e.mov_r_imm32(R::rcx, 1000000);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Be, "pw_eu32");
    m.label("pw_dst");
    die_static(m, MSG_POW_EST);
    m.label("pw_eu32");
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 32);
    m.jcc(Cc::Eq, "pw_lp");
    die_static(m, MSG_POW_EXP); // VM 中 est 恒先炸——死码保序（读护栏）
                                // —— 快速幂：r14=acc r15=底；imul 置 OF——溢出即升格重算（VM BigInt 域）——
    m.label("pw_lp");
    m.e.mov_r_imm32(R::r14, 1);
    m.e.mov_r(R::r15, R::r12);
    m.label("pw_loop");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "pw_dn");
    m.e.mov_r(R::rcx, R::r13);
    m.e.mov_r_imm32(R::r11, 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rcx), R::r11);
    m.jcc(Cc::Eq, "pw_sqr");
    m.e.mov_r(R::rax, R::r14);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r15));
    m.jcc(Cc::O, "pw_big");
    m.e.mov_r(R::r14, R::rax);
    m.label("pw_sqr");
    m.e.shr_rm_imm8(OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "pw_dn"); // 指数耗尽——免尾乘
    m.e.mov_r(R::rax, R::r15);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r15));
    m.jcc(Cc::O, "pw_big");
    m.e.mov_r(R::r15, R::rax);
    m.jmp("pw_loop");
    m.label("pw_dn");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_r(R::rdx, R::r14);
    m.jmp("pw_ret");
    // —— 升格：原底 from_i64 → rt_pow_bin（原指数自槽重取——r13 已被循环破坏）——
    m.label("pw_big");
    m.e.mov_r(R::r13, mem(R::rbp, -40));
    m.e.mov_r(R::rdi, R::r12);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::r12, R::rax);
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_pow_bin");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_BIG as i32);
    m.label("pw_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

// ==================== M5b：bignum 升格族（§六之十一笔记定稿照抄） ====================
// BigObj＝StrObj 16B 头复用（sign:i64@0、nlimbs:i64@8、limbs[u32]@16 LE），
// rt_str_new(4n) 分配；族内游标＝bytes 指针（limb 区自 bytes+0，头在 −16）；
// 全族出口尾跳 rt_big_norm；地址合成＝「mov r10,i; shl 2; add r10,base」。

/// rt_big_from_i64(rdi=i64) → rax=BigObj*
fn emit_big_from_i64(m: &mut Em) {
    m.label("rt_big_from_i64");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::rax, R::rdi);
    m.e.mov_r_imm32(R::rsi, 0); // sign=0
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ge, "bf_pos");
    m.e.mov_r_imm32(R::rsi, 1);
    m.e.neg_rm(OpRm::Reg(R::rax)); // min 幅值＝2^63（无符号解读）
    m.label("bf_pos");
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 32);
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bf_n1");
    m.e.mov_r_imm32(R::rdx, 2);
    m.label("bf_n1");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bf_nv");
    m.e.mov_r_imm32(R::rdx, 0); // 零
    m.label("bf_nv");
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 幅值
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdx); // n
    m.e.mov_rm_r(mem(R::rbp, -64), R::rsi); // sign
    m.e.mov_r(R::rdi, R::rdx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax); // bytes
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bf_dn");
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_rm32_r32(mem(R::rbx, 0), R::rcx); // limb0
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 2);
    m.jcc(Cc::B, "bf_dn");
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 32);
    m.e.mov_rm32_r32(mem(R::rbx, 4), R::rcx); // limb1
    m.label("bf_dn");
    m.e.lea_r_m(R::rax, Mem::disp(R::rbx, -16)); // obj＝bytes−16（M5-5：曾返 bytes）
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_norm(rdi=BigObj*)：剔高位零 limb；空→sign=0
fn emit_big_norm(m: &mut Em) {
    m.label("rt_big_norm");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.mov_r(R::rbx, R::rdi);
    m.e.mov_r(R::rcx, mem(R::rbx, BIG_N));
    m.label("bn_lp");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "bn_z");
    m.e.mov_r(R::rdx, R::rcx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rbx);
    m.e.mov_r32_rm32(R::rax, mem(R::rdx, BIG_LIMBS));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bn_d");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.jmp("bn_lp");
    m.label("bn_d");
    m.e.mov_rm_r(mem(R::rbx, BIG_N), R::rcx);
    m.jmp("bn_q");
    m.label("bn_z");
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem(R::rbx, BIG_N), R::rcx);
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.label("bn_q");
    m.e.mov_r(R::rax, R::rbx); // 返回 obj（尾跳 norm 的调用链依赖此约定——M5-6）
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_bitlen(rdi=BigObj*) → rax=有效位数（零值→0；M9b-3 新原语，leaf 无调用：
/// 只用 rax/rcx/rdx/r8）。顶肢 lzcnt 前必零扩展（M5b-23 房规）。
fn emit_big_bitlen(m: &mut Em) {
    m.label("rt_big_bitlen");
    m.e.mov_r32_rm32(R::rax, mem(R::rdi, BIG_N)); // nlimbs（零扩展）
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "bbl_n");
    m.e.ret(); // 零值 → 0
    m.label("bbl_n");
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 2); // (n−1)×4 字节
    m.e.mov_r(R::rdx, R::rdi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::rcx);
    m.e.mov_r32_rm32(R::rdx, mem(R::rdx, BIG_LIMBS)); // 顶肢零扩展（防邻肢垃圾）
    m.e.lzcnt_r_rm(R::rdx, OpRm::Reg(R::rdx)); // lzcnt64＝32＋lzcnt32
    m.e.mov_r(R::r8, R::rdx);
    m.e.mov_r_imm32(R::rdx, 64);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rdx), R::r8); // 顶肢有效位
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 5); // (n−1)×32
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rdx);
    m.e.ret();
}

/// rt_dec_f64(rdi=数字串 ptr, rsi=cnt, rdx=e', rcx=neg) → rax=f64 位形 / die MSG_TN_OVF
/// （M9b-3：与 fltspec::dec_f64_spec 逐行同构——正确舍入（guard/round/sticky＋次正规）。
/// 防御性帧设计（首稿四轮攻坚教训）：槽位全部 rbp 负偏移向下排、帧深富余 sub 200、
/// 跨调用持值一律 bump BigObj*（式②已证 divmod 余数 bump 稳定）／帧槽，不持裸栈指针。）
/// 槽：-48 M｜-56 P｜-64 A｜-72 Q｜-80 R｜-88 low｜-96 half｜-104 qh｜-112 s｜
///     -120 blP｜-128 blM｜-136 blQ｜-144 kk｜-152 e_exp｜-160 md_ptr｜-168 md_len｜-176 misc
/// D385：e'≥0 支路补「位数恰 1024 的舍入溢出」判（N ≥ 2^1024−2^970 → die）——此前只看
/// 位数 >1024，`1.7976931348623159e308` 一类（DBL_MAX 之上、2^1024 之下）落进
/// rt_big_to_f64 的域外，三端不一致。
fn emit_dec_f64(m: &mut Em) {
    m.label("rt_dec_f64");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 200);
    m.e.mov_r(R::r12, R::rdi); // 串 ptr
    m.e.mov_r(R::r13, R::rsi); // cnt
    m.e.mov_r(R::r14, R::rdx); // e'
    m.e.mov_r(R::r15, R::rcx); // neg
                               // ── 剥前导零 ──
    m.e.alu_r_rm(AluOp::Xor, R::r8, OpRm::Reg(R::r8)); // i
    m.label("df_z_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::r13);
    m.jcc(Cc::Ae, "df_z_dn");
    m.e.mov_r(R::rax, R::r12);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx)); // 8A 房规：先清
    m.e.mov_r8_rm8(R::rcx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 0x30);
    m.jcc(Cc::Ne, "df_z_dn");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("df_z_lp");
    m.label("df_z_dn");
    m.e.mov_r(R::rax, R::r12);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r8);
    m.e.mov_rm_r(mem(R::rbp, -160), R::rax); // md_ptr
    m.e.mov_r(R::rax, R::r13);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::r8);
    m.e.mov_rm_r(mem(R::rbp, -168), R::rax); // md_len
                                             // ── 值为零 → ±0 ──
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rbp, -168), 0);
    m.jcc(Cc::Ne, "df_m");
    m.label("df_zero");
    m.e.mov_r(R::rax, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 63); // sign 位
    m.jmp("df_ret");
    // ── M = big_from_dec(md) ──
    m.label("df_m");
    m.e.mov_r(R::rdi, mem(R::rbp, -160));
    m.e.mov_r(R::rsi, mem(R::rbp, -168));
    m.call("rt_big_from_dec");
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // M
                                            // ── e' 正负分派 ──
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::S, "df_neg");
    // ══ e'≥0：N = M·10^e' → to_f64 ══
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::r14), 309);
    m.jcc(Cc::Ge, "df_ovf"); // v ≥ 10^309 > DBL_MAX

    m.e.mov_r_imm32(R::rdi, 10);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r14);
    m.call("rt_pow_bin"); // 10^e'

    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.call("rt_big_mul"); // N
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_big_bitlen");

    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 1024);
    m.jcc(Cc::A, "df_ovf"); // > 2^1024 → inf
    // D385：位数恰为 1024（N ∈ [2^1023, 2^1024)）仍可能舍入到无穷——N ≥ 2^1024−2^970
    // 即溢出（半途之下最近的 f64 是 DBL_MAX＝2^1024−2^971，其上向偶＝2^1024＝inf）。
    // 判式：位 970..1023 全 1 ⇔ limb[31]:limb[30] 按 64 位小端一次装载、右移 10 位后
    // 恰为 54 个 1（首稿用 32 位装载比符号扩展的 −1——零扩展值永不相等，围栏抓出）；
    // 位数 1024 ⇒ 肢数恰 32（顶肢非零的不变式）。rax 此后无活值，借作 54 位掩码
    m.jcc(Cc::Ne, "df_fin");
    m.e.mov_r(R::rdi, mem(R::rbp, -64));
    m.e.mov_r(R::rdx, mem(R::rdi, BIG_LIMBS + 30 * 4));
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 10);
    m.e.mov_r_imm64(R::rax, 0x003F_FFFF_FFFF_FFFF);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rdx), R::rax);
    m.jcc(Cc::Eq, "df_ovf");
    m.label("df_fin");
    m.e.mov_r(R::rdi, mem(R::rbp, -64));
    m.call("rt_big_to_f64"); // rax = f64 位形
    m.jmp("df_sign_ret");
    m.label("df_ovf");
    die_static(m, MSG_TN_OVF);
    // ══ e'<0：正确舍入路径 ══
    m.label("df_neg");
    m.e.mov_r(R::rax, R::r14);
    m.e.neg_rm(OpRm::Reg(R::rax));
    m.e.mov_rm_r(mem(R::rbp, -176), R::rax); // d = −e'
                                             // 快出：md_len − d ≤ −325 → ±0
    m.e.mov_r(R::rcx, mem(R::rbp, -168));
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rcx), R::rax);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), -325);
    m.jcc(Cc::Gt, "df_n1");
    m.jmp("df_zero");
    m.label("df_n1");
    // P = 10^d
    m.e.mov_r_imm32(R::rdi, 10);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -176));
    m.call("rt_pow_bin");
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // P
                                            // blP / blM
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_big_bitlen");
    m.e.mov_rm_r(mem(R::rbp, -120), R::rax); // blP
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.call("rt_big_bitlen");
    m.e.mov_rm_r(mem(R::rbp, -128), R::rax); // blM
                                             // s = max(55 + blP − blM, 0)
    m.e.mov_r(R::rax, mem(R::rbp, -120)); // blP
    m.e.alu_r_rm(AluOp::Sub, R::rax, mem(R::rbp, -128)); // −blM
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 55);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "df_s_zero");
    m.jmp("df_s_ok");
    m.label("df_s_zero");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.label("df_s_ok");
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax); // s
                                             // A = M × 2^s
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -112));
    m.call("rt_pow_bin"); // 2^s
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.call("rt_big_mul");
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // A
                                            // Q,R = divmod(A, P)
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.call("rt_big_divmod");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax); // Q
    m.e.mov_rm_r(mem(R::rbp, -80), R::rdx); // R
                                            // blQ / kk = blQ − 53
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.call("rt_big_bitlen");
    m.e.mov_rm_r(mem(R::rbp, -136), R::rax); // blQ
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 53);
    m.e.mov_rm_r(mem(R::rbp, -144), R::rax); // kk
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Gt, "df_kk_pos");
    // kk≤0：qh=Q；low=half=0（BigObj 零形）
    m.e.mov_r(R::rax, mem(R::rbp, -72));
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rdi, OpRm::Reg(R::rdi));
    m.call("rt_big_from_i64");
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // low=0
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax); // half=0
    m.jmp("df_up");
    m.label("df_kk_pos");
    // qh,low = divmod(Q, 2^kk)；half = 2^(kk−1)
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -144));
    m.call("rt_pow_bin");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.call("rt_big_divmod");
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax); // qh
    m.e.mov_rm_r(mem(R::rbp, -88), R::rdx); // low
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -144));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rsi), 1);
    m.call("rt_pow_bin");
    m.e.mov_rm_r(mem(R::rbp, -96), R::rax); // half
    m.label("df_up");
    // up = low>half ||（low==half &&（R≠0 || qh 奇））
    m.e.mov_r(R::rdi, mem(R::rbp, -88));
    m.e.mov_r(R::rsi, mem(R::rbp, -96));
    m.call("rt_big_cmp"); // rax=−1/0/1
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Gt, "df_up1");
    m.jcc(Cc::Lt, "df_up0");
    m.e.mov_r(R::rdi, mem(R::rbp, -80)); // R≠0？
    m.call("rt_big_bitlen");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "df_up1");
    m.e.mov_r(R::rax, mem(R::rbp, -104)); // qh 奇？
    m.e.mov_r32_rm32(R::rax, mem(R::rax, BIG_LIMBS));
    m.e.test_rm_imm32(OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Ne, "df_up1");
    m.jmp("df_up0");
    m.label("df_up1");
    m.e.mov_r(R::rdi, mem(R::rbp, -104));
    m.e.mov_r_imm32(R::rsi, 1);
    m.call("rt_big_add_i64"); // qh+1
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.label("df_up0");
    // e_exp = blQ − 1 − s
    m.e.mov_r(R::rax, mem(R::rbp, -136));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.alu_r_rm(AluOp::Sub, R::rax, mem(R::rbp, -112));
    m.e.mov_rm_r(mem(R::rbp, -152), R::rax); // e_exp
                                             // qh 54 位回缩：qh >>= 1（divmod by 2 取商）、e_exp+=1
    m.e.mov_r(R::rdi, mem(R::rbp, -104));
    m.call("rt_big_bitlen");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 54);
    m.jcc(Cc::Ne, "df_no54");
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -104));
    m.call("rt_big_divmod");
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, mem(R::rbp, -152), 1);
    m.label("df_no54");
    // e_exp > 1023 → 溢出 die
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rbp, -152), 1023);
    m.jcc(Cc::Gt, "df_ovf");
    // e_exp < −1022 → 次正规
    m.e.alu_rm_imm32(AluOp::Cmp, mem(R::rbp, -152), -1022);
    m.jcc(Cc::Lt, "df_sub");
    // ══ 正规位形：sign | (e_exp+1023)<<52 |（qh − 2^52）══
    m.e.mov_r(R::rax, mem(R::rbp, -104));
    m.e.mov_r32_rm32(R::rcx, mem(R::rax, BIG_LIMBS)); // limbs[0]
    m.e.mov_r32_rm32(R::rdx, mem(R::rax, BIG_N));
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Be, "df_f1");
    m.e.mov_r32_rm32(R::rdx, mem(R::rax, BIG_LIMBS + 4)); // limbs[1]
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rcx), R::rdx);
    m.label("df_f1");
    m.e.mov_r_imm64(R::rdx, 1u64 << 52);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rcx), R::rdx); // field
    m.e.mov_r(R::rax, mem(R::rbp, -152));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rax), 1023);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 52);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::rcx);
    m.jmp("df_sign_ret");
    // ══ 次正规：mm = round(M·2^1074 / P) ══
    m.label("df_sub");
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r_imm32(R::rsi, 1074);
    m.call("rt_pow_bin");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -48));
    m.call("rt_big_mul"); // A2
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.call("rt_big_divmod"); // Q2, R2
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.mov_rm_r(mem(R::rbp, -80), R::rdx);
    // two_R = R2 × 2；c = cmp(two_R, P)
    m.e.mov_r_imm32(R::rdi, 2);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.call("rt_big_mul");
    m.e.mov_rm_r(mem(R::rbp, -88), R::rax); // two_R
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, mem(R::rbp, -56));
    m.call("rt_big_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Gt, "df_sub_up");
    m.jcc(Cc::Lt, "df_sub_st");
    m.e.mov_r(R::rax, mem(R::rbp, -72)); // 半途：Q2 奇 → 进
    m.e.mov_r32_rm32(R::rax, mem(R::rax, BIG_LIMBS));
    m.e.test_rm_imm32(OpRm::Reg(R::rax), 1);
    m.jcc(Cc::Ne, "df_sub_up");
    m.jmp("df_sub_st");
    m.label("df_sub_up");
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.e.mov_r_imm32(R::rsi, 1);
    m.call("rt_big_add_i64");
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax); // mm
    m.label("df_sub_st");
    // mm 零 → ±0；mm 53 位 → 最小正规；否则 位形 = sign | mm
    m.e.mov_r(R::rdi, mem(R::rbp, -72));
    m.call("rt_big_bitlen");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "df_zero");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 53);
    m.jcc(Cc::Ne, "df_sub_v");
    m.e.mov_r_imm64(R::rax, 1u64 << 52); // 舍入至最小正规
    m.jmp("df_sign_ret");
    m.label("df_sub_v");
    m.e.mov_r(R::rax, mem(R::rbp, -72));
    m.e.mov_r32_rm32(R::rcx, mem(R::rax, BIG_LIMBS));
    m.e.mov_r32_rm32(R::rdx, mem(R::rax, BIG_N));
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rdx), 1);
    m.jcc(Cc::Be, "df_sv1");
    m.e.mov_r32_rm32(R::rdx, mem(R::rax, BIG_LIMBS + 4));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rcx), R::rdx);
    m.label("df_sv1");
    m.e.mov_r(R::rax, R::rcx);
    m.jmp("df_sign_ret");
    // ── 返回 ──
    m.label("df_sign_ret");
    m.e.test_rm_r(OpRm::Reg(R::r15), R::r15);
    m.jcc(Cc::Eq, "df_ret");
    m.e.mov_r_imm64(R::r10, 0x8000_0000_0000_0000u64);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r10);
    m.label("df_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 200);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_from_dec(rdi=十进制数字串 ptr, rsi=len) → rax=BigObj*（LoadConst BIG）
/// 单环 mul-add：cur = limb×10 + carry + (首 limb ? d : 0)；宽度 W=len/10+2。
fn emit_big_from_dec(m: &mut Em) {
    m.label("rt_big_from_dec");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // 串
    m.e.mov_r(R::r13, R::rsi); // len
                               // W = len/8+4（rax 必先装 len——div 除 rdx:rax；M5b-7：曾误写 rdi，rax 残值致巨型分配）
    m.e.mov_r(R::rax, R::r13);
    m.e.mov_r_imm32(R::r10, 8);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.div_rm(OpRm::Reg(R::r10)); // rax=len/8
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 4);
    m.e.mov_r(R::r14, R::rax); // W（10^len 需 0.1038len limbs——len/8+4 全域安全）
    m.e.mov_r(R::rdi, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax); // bytes
                               // 清零 W limb
    m.e.mov_r_imm32(R::rcx, 0);
    m.label("fd_z");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r14);
    m.jcc(Cc::Ae, "fd_zd");
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rbx);
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm32_r32(mem(R::r10, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("fd_z");
    m.label("fd_zd");
    // 逐 digit（r8=digit 游标）：全宽 ×10 + d（r10=carry、r9=limb 游标、r15=d）
    m.e.mov_r_imm32(R::r8, 0);
    m.label("fd_d");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r8), R::r13);
    m.jcc(Cc::Ae, "fd_dn");
    m.e.mov_r(R::rax, R::r8);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r12);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.mov_r8_rm8(R::rdx, mem(R::rax, 0));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdx), b'0' as i8);
    m.e.mov_r_imm32(R::r10, 0); // carry
    m.e.mov_r_imm32(R::r9, 0); // limb 游标
    m.label("fd_l");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r9), R::r14);
    m.jcc(Cc::Ae, "fd_ld");
    m.e.mov_r(R::rax, R::r9);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.mov_r(R::rdi, R::rax);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rbx);
    m.e.mov_r32_rm32(R::rax, mem(R::rdi, 0)); // limb（零扩展）
    m.e.mov_r(R::r11, R::rax);
    m.e.mov_r_imm32(R::rax, 10);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::r11)); // limb×10
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10); // +carry
    m.e.test_rm_r(OpRm::Reg(R::r9), R::r9);
    m.jcc(Cc::Ne, "fd_nof");
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rdx); // 首 limb +d
    m.label("fd_nof");
    m.e.mov_rm32_r32(mem(R::rdi, 0), R::rax); // 存低 32
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.mov_r(R::r10, R::rax); // carry = cur>>32
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.jmp("fd_l");
    m.label("fd_ld");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("fd_d");
    m.label("fd_dn");
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, R::r14);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbx, -16));
    m.label("fd_out");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.jmp("rt_big_norm");
}

/// rt_big_neg(rdi=BigObj*) → rax=新 BigObj*（值语义新对象；零守卫 sign=0）
fn emit_big_neg(m: &mut Em) {
    m.label("rt_big_neg");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::rdi, mem(R::r12, BIG_N));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax); // 新 bytes
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N));
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    // sign = n==0 ? 0 : 1−源sign
    m.e.mov_r(R::rax, mem(R::r12, BIG_SIGN));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "ng_z");
    m.e.mov_r_imm32(R::r10, 1);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rax);
    m.e.mov_r(R::rax, R::r10);
    m.label("ng_z");
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rax);
    // limbs 拷贝环
    m.e.mov_r_imm32(R::rcx, 0);
    m.label("ng_cp");
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, mem(R::r12, BIG_N));
    m.jcc(Cc::Ae, "ng_dn");
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r12);
    m.e.mov_r32_rm32(R::rax, mem2(R::rdi, BIG_LIMBS));
    m.e.mov_r(R::rsi, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::rbx);
    m.e.mov_rm32_r32(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ng_cp");
    m.label("ng_dn");
    m.e.lea_r_m(R::rax, Mem::disp(R::rbx, -16));
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_div_small(rdi=obj, rsi=u64 除数 1..2^32) → rax=商 obj, rdx=余数 i64
/// （高位到低位：cur = rem<<32|limb → divq；商 sign 沿用被除数；出口 norm）
fn emit_big_div_small(m: &mut Em) {
    m.label("rt_big_div_small");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi); // 除数
    m.e.mov_r(R::r14, mem(R::r12, BIG_N));
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::r15, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax); // 商 bytes
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // rem = 0
    m.e.mov_r(R::rcx, R::r14); // i = n（高→低）
    m.label("ds_lp");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "ds_fin");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_r(R::rdx, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.e.mov_r(R::r10, R::rdx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r12);
    m.e.mov_r32_rm32(R::r11, mem2(R::r10, BIG_LIMBS)); // limb[i]
    m.e.mov_r(R::rax, mem(R::rbp, -56)); // rem
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 32); // rem < 除数 ≤ 2^32−1 → rem<<32 < 2^64 安全
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11); // cur
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.div_rm(OpRm::Reg(R::r13)); // rax=cur/v rdx=cur%v
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdx); // rem
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rbx);
    m.e.mov_rm32_r32(mem(R::r10, 0), R::rax); // q[i]
    m.jmp("ds_lp");
    m.label("ds_fin");
    m.e.mov_r(R::rcx, R::r15); // n（等宽——norm 剔前导零）
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbx, -16));
    m.call("rt_big_norm");
    m.e.mov_r(R::rdx, mem(R::rbp, -56)); // 余数
    m.e.mov_r(R::rax, R::rdi); // norm 只改内容——rdi 仍为 obj
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_to_str(rdi=obj) → rax=StrObj*（十进制；短除 10^9 收组＋int_to_buf 拼装；
/// 负号前置；工作缓冲 4×(2n+8)——组数 ≤1.07n+1 与 limb 区共容）
fn emit_big_to_str(m: &mut Em) {
    m.label("rt_big_to_str");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 64);
    m.e.mov_r(R::r12, R::rdi); // obj
                               // 零快速路：n==0 → "0"
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_N), 0);
    m.jcc(Cc::Ne, "ts_wb");
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r_imm32(R::rax, b'0' as i32);
    m.e.mov_rm8_r8(mem(R::rbx, 0), R::rax);
    m.e.lea_r_m(R::rax, Mem::disp(R::rbx, -16)); // obj（M5-5 家族）
    m.jmp("ts_out");
    // 工作缓冲 4*(2.5n+16)：肢体占 n 槽，十进制分组 ≤ ⌈9.64n/9⌉ = 1.07n+1 槽——
    // 旧式 4*(2n+8) 只余 n+8 槽，n>114 肢（≈1,100 位）起分组区下沉踩踏被除肢体，
    // 输出变长且中段补零（D069：静默错值）。2.5n 覆盖 2.07n+9 的上界并留余量。
    m.label("ts_wb");
    m.e.mov_r(R::rdi, mem(R::r12, BIG_N));
    m.e.mov_r(R::r10, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::r10), 1); // n/2
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 1); // 2n
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10); // 2.5n
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 16);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2); // 字节
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax); // buf bytes
                               // 拷 limbs 到缓冲前段
    m.e.mov_r(R::r14, mem(R::r12, BIG_N)); // 活动宽
    m.e.mov_r_imm32(R::rcx, 0);
    m.label("ts_cp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r14);
    m.jcc(Cc::Ae, "ts_cpd");
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r12);
    m.e.mov_r32_rm32(R::rax, mem2(R::rdi, BIG_LIMBS));
    m.e.mov_r(R::rsi, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::rbx);
    m.e.mov_rm32_r32(mem(R::rsi, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ts_cp");
    m.label("ts_cpd");
    // 组写游标＝缓冲尾（与分配同式：4*(2.5n+16)），从尾往前收组
    m.e.mov_r(R::rdi, mem(R::r12, BIG_N));
    m.e.mov_r(R::r10, R::rdi);
    m.e.shr_rm_imm8(OpRm::Reg(R::r10), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 1);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r10);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 16);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rbx);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdi); // 组游标（排他低）
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // 组数 = 0
    m.e.mov_r_imm64(R::r13, 1_000_000_000u64 as i64 as u64); // 10^9
    m.label("ts_rd");
    // 全零检查（活动宽内）
    m.e.mov_r_imm32(R::rcx, 0);
    m.label("ts_ck");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r14);
    m.jcc(Cc::Ae, "ts_zero");
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rbx);
    m.e.mov_r32_rm32(R::rax, mem(R::rdi, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "ts_dv");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ts_ck");
    m.label("ts_zero");
    m.jmp("ts_asm");
    // 除环：rem=0；i 高→低（cur = rem<<32|limb ÷ 10^9）
    m.label("ts_dv");
    m.e.mov_r_imm32(R::rax, 0); // rem
    m.e.mov_r(R::rcx, R::r14);
    m.label("ts_dl");
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "ts_dd");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rbx);
    m.e.mov_r32_rm32(R::r11, mem(R::rdi, 0)); // limb[i]
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 32); // rem<10^9 安全
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11);
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.e.div_rm(OpRm::Reg(R::r13));
    m.e.mov_rm32_r32(mem(R::rdi, 0), R::rax); // 商回写
    m.e.mov_r(R::rax, R::rdx); // rem
    m.jmp("ts_dl");
    m.label("ts_dd");
    m.e.mov_r(R::rdi, mem(R::rbp, -56));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rdi), 4);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rdi);
    m.e.mov_rm32_r32(mem(R::rdi, 0), R::rax); // 存组
    m.e.mov_r(R::rax, mem(R::rbp, -64));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1);
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax); // 组数++
    m.jmp("ts_rd");
    m.label("ts_asm");
    // ——拼装：总长 = sign + 首组位数 + 9×(组数−1)。乘积落 [rbp-104]——
    //    必在 int_to_buf 草稿区 [rbp-101, rbp-80] 之下（M5b-6：曾落 -88 被草稿覆写；
    //    另 rt_int_to_buf clobber rax/rcx——乘积必须落槽）
    m.e.mov_r(R::rcx, mem(R::rbp, -64)); // 组数
    m.e.mov_r(R::rax, R::rcx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.mov_r_imm32(R::rdx, 9);
    m.e.imul_r_rm(R::rax, OpRm::Reg(R::rdx)); // 9×(组数−1)
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax);
    m.e.mov_r(R::rdx, mem(R::rbp, -56)); // 首组地址（最高有效组）
    m.e.mov_r32_rm32(R::rdi, mem(R::rdx, 0)); // 首组值
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -80));
    m.call("rt_int_to_buf"); // rax=首组位数（草稿@[rbp-80]）
    m.e.mov_r(R::r15, R::rax);
    m.e.mov_r(R::rax, mem(R::r12, BIG_SIGN));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r15);
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -104));
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax); // 总长
                                            // [rbp-104] 转役「剩余组数」（乘积已并入总长，用完即弃）——
                                            // 环内剩余计数不可用 r9：rt_int_to_buf 以 r9 为除数 10，跨调用必被 clobber（M5b-8）；
                                            // 计算走 rcx——rax 须保总长（曾误重用 rax 致总长被组数−1 覆盖，M5b-10）
    m.e.mov_r(R::rcx, mem(R::rbp, -64));
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_rm_r(mem(R::rbp, -104), R::rcx);
    m.e.mov_r(R::rdi, R::rax);
    m.call("rt_str_new");
    m.e.mov_r(R::r14, R::rax); // 输出 bytes
    m.e.mov_r(R::rax, mem(R::r12, BIG_SIGN));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 游标 = sign（0/1）
                                            // 负号
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "ts_nsg");
    m.e.mov_r_imm32(R::rax, b'-' as i32);
    m.e.mov_rm8_r8(mem(R::r14, 0), R::rax);
    m.label("ts_nsg");
    // 首组：草稿拷 r15 字节——int_to_buf 排他尾向下写，数字落 [尾−len, 尾)，
    // 源必取 尾−len（M5b-11：曾取尾本身，拷到上方残留——各 obj 头）
    m.e.mov_r(R::rdi, R::r14);
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::rbp, -48));
    m.e.mov_r(R::rsi, R::rbp);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsi), 80);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rsi), R::r15); // 尾 − len
    m.e.mov_r(R::rdx, R::r15);
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r15);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax); // 游标 += 首组位
                                            // 后续组：v+10^9 → 10 位草稿 → 跳首字符拷 9 位（r9 计数禁用——
                                            // rt_int_to_buf 以 r9 为除数，跨调用必被 clobber；剩余组走 [rbp-104] 槽，M5b-8）
    m.e.mov_r(R::r15, mem(R::rbp, -56)); // 组游标（指向首组=最高组；环内先步进再读——M5b-12）
    m.label("ts_g");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbp, -104), 0);
    m.jcc(Cc::Eq, "ts_gd");
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 4); // 跳过首组
    m.e.mov_r32_rm32(R::rax, mem(R::r15, 0));
    m.e.mov_r(R::rdi, R::rax);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r13); // +10^9
    m.e.lea_r_m(R::rsi, Mem::disp(R::rbp, -80));
    m.call("rt_int_to_buf"); // rax=10
    m.e.mov_r(R::rdi, R::r14);
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::rbp, -48));
    m.e.mov_r(R::rsi, R::rbp);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsi), 89); // 草稿 [尾−10, 尾) 跳首 '1'——从 尾−9 起（M5b-11：曾误 −79）
    m.e.mov_r_imm32(R::rdx, 9);
    m.call("rt_memcpy");
    m.e.mov_r(R::rax, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 9);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rax);
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -104), 1);
    m.jmp("ts_g");
    m.label("ts_gd");
    m.e.lea_r_m(R::rax, Mem::disp(R::r14, -16)); // obj＝bytes−16（M5-5 家族）
    m.label("ts_out");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 64);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_mag_add(rdi=a, rsi=b) → rax=BigObj*（幅值加；sign 沿用 a；出口 norm）
/// 肢区读址：obj+BIG_LIMBS（M5b-13：曾漏 +16 把 sign/n 头当肢读——升格算术全错之源）
fn emit_mag_add(m: &mut Em) {
    m.label("rt_mag_add");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N));
    m.e.mov_r(R::rdx, mem(R::r13, BIG_N));
    m.e.mov_r(R::r14, R::rdx); // hi = max（M5b-15：Lt 跳——原 Ge 反向，a≥b 时漏取 rcx）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Lt, "ma_hi");
    m.e.mov_r(R::r14, R::rcx);
    m.label("ma_hi");
    m.e.mov_r(R::rdi, R::r14);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdi), 1);
    m.e.mov_r(R::r15, R::rdi); // hi+1（尾槽）
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // carry
    m.e.mov_r_imm32(R::rcx, 0); // i
    m.label("ma_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r14);
    m.jcc(Cc::Ae, "ma_fin");
    m.e.mov_r(R::rax, mem(R::rbp, -56)); // sum = carry
    m.e.mov_r(R::r9, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, mem(R::r12, BIG_N));
    m.jcc(Cc::Ae, "ma_b");
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r12);
    m.e.mov_r32_rm32(R::r11, mem(R::r10, BIG_LIMBS));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11);
    m.label("ma_b");
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, mem(R::r13, BIG_N));
    m.jcc(Cc::Ae, "ma_st");
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r13);
    m.e.mov_r32_rm32(R::r11, mem(R::r10, BIG_LIMBS));
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11);
    m.label("ma_st");
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rbx);
    m.e.mov_rm32_r32(mem(R::r10, 0), R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // carry
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ma_lp");
    m.label("ma_fin");
    m.e.mov_r(R::r10, R::r14);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rbx);
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.mov_rm32_r32(mem(R::r10, 0), R::rcx); // 尾进位槽
    m.e.mov_r(R::rcx, R::r15);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbx, -16));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.jmp("rt_big_norm");
}

/// rt_mag_sub(rdi=a, rsi=b) → rax=BigObj*（幅值减；|a|≥|b| 调用方保证；出口 norm）
fn emit_mag_sub(m: &mut Em) {
    m.label("rt_mag_sub");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::r14, mem(R::r12, BIG_N)); // n = na
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::r15, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // borrow
    m.e.mov_r_imm32(R::rcx, 0);
    m.label("ms_lp");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r14);
    m.jcc(Cc::Ae, "ms_fin");
    m.e.mov_r(R::r9, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r12);
    m.e.mov_r32_rm32(R::rax, mem(R::r10, BIG_LIMBS)); // a[i]（M5b-13：+16）
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, mem(R::r13, BIG_N));
    m.jcc(Cc::Ae, "ms_nob");
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r13);
    m.e.mov_r32_rm32(R::r11, mem(R::r10, BIG_LIMBS)); // b[i]（M5b-13）
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::r11);
    m.label("ms_nob");
    m.e.alu_r_rm(AluOp::Sub, R::rax, mem(R::rbp, -56)); // −borrow
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ge, "ms_nb2");
    m.e.mov_r_imm32(R::r11, 1);
    m.e.mov_rm_r(mem(R::rbp, -56), R::r11); // borrow = 1
    m.e.mov_r_imm64(R::r11, 0x1_0000_0000);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r11);
    m.jmp("ms_st");
    m.label("ms_nb2");
    m.e.mov_r_imm32(R::r11, 0);
    m.e.mov_rm_r(mem(R::rbp, -56), R::r11);
    m.label("ms_st");
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rbx);
    m.e.mov_rm32_r32(mem(R::r10, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ms_lp");
    m.label("ms_fin");
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, R::r14);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbx, -16));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.jmp("rt_big_norm");
}

/// rt_mag_cmp(rdi=a, rsi=b) → rax=−1/0/1（纯幅值；norm 形输入）
fn emit_mag_cmp(m: &mut Em) {
    m.label("rt_mag_cmp");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N));
    m.e.mov_r(R::rdx, mem(R::r13, BIG_N));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Eq, "mc_go");
    m.e.mov_r_imm32(R::rax, 1);
    m.jcc(Cc::Gt, "mc_q");
    m.e.mov_r_imm32(R::rax, -1);
    m.jmp("mc_q");
    m.label("mc_go");
    m.e.mov_r(R::r10, R::rcx); // n 入 r10（长度相等时 rcx==n）——je 须经此门（M5b-34）
    m.label("mc_lp");
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "mc_eq");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r10), 1);
    m.e.mov_r(R::rbx, R::r10);
    m.e.shl_rm_imm8(OpRm::Reg(R::rbx), 2);
    m.e.mov_r(R::rdi, R::rbx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r12);
    m.e.mov_r32_rm32(R::rax, mem2(R::rdi, BIG_LIMBS));
    m.e.mov_r(R::rsi, R::rbx);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r13);
    m.e.mov_r32_rm32(R::rcx, mem2(R::rsi, BIG_LIMBS)); // b[i] 落 ecx——计数走 r10（M5b-34）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Eq, "mc_lp");
    m.e.mov_r_imm32(R::rax, 1);
    m.jcc(Cc::A, "mc_q");
    m.e.mov_r_imm32(R::rax, -1);
    m.jmp("mc_q");
    m.label("mc_eq");
    m.e.mov_r_imm32(R::rax, 0);
    m.label("mc_q");
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_mag_mul(rdi=a, rsi=b) → rax=BigObj*（mulmnu 权威形态：轮末 carry 赋值 w[i+nb]；零快速路；出口 norm）
fn emit_mag_mul(m: &mut Em) {
    m.label("rt_mag_mul");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::r14, mem(R::r12, BIG_N));
    m.e.alu_r_rm(AluOp::Add, R::r14, mem(R::r13, BIG_N)); // na+nb
    m.e.test_rm_r(OpRm::Reg(R::r14), R::r14);
    m.jcc(Cc::Ne, "mm_alloc");
    // 零
    m.e.mov_r_imm32(R::rdi, 0);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    // 尾跳 rt_big_norm 约定入参＝rdi（BigObj*）——曾误写 lea rax（非零分支 mm_id 正确
    // 写 lea rdi）：零分支留下 rdi 垃圾（rt_str_new 调后值）使 rt_big_norm 解引用崩
    // （x86 原生 BigInt 零参与乘法 SIGSEGV；A64 无此病）。
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbx, -16));
    m.jmp("mm_out");
    m.label("mm_alloc");
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::r15, R::r14); // n = na+nb
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r_imm32(R::rcx, 0);
    m.label("mm_z");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r15);
    m.jcc(Cc::Ae, "mm_zd");
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::rbx);
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm32_r32(mem(R::r10, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("mm_z");
    m.label("mm_zd");
    m.e.mov_r_imm32(R::r8, 0); // i
    m.label("mm_i");
    m.e.alu_r_rm(AluOp::Cmp, R::r8, mem(R::r12, BIG_N));
    m.jcc(Cc::Ae, "mm_id");
    m.e.mov_r(R::r9, R::r8);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.mov_r(R::r10, R::r9);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r12);
    m.e.mov_r32_rm32(R::r11, mem(R::r10, BIG_LIMBS)); // ai（零扩展常驻 r11；M5b-13：+16）
    m.e.mov_r_imm32(R::rax, 0);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax); // carry
    m.e.mov_r_imm32(R::r9, 0); // j——专职计数（M5b-19：rcx 曾被 res 读覆写，j 打转）
    m.label("mm_j");
    m.e.alu_r_rm(AluOp::Cmp, R::r9, mem(R::r13, BIG_N));
    m.jcc(Cc::Ae, "mm_jd");
    m.e.mov_r(R::rax, R::r11);
    m.e.mov_r(R::r10, R::r9);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.mov_r(R::rdi, R::r10);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::r13);
    // b[j] 零扩展先载入（M5b-18：曾 64 位 mul 直读 [rdi+16]——连读 b[j+1] 4 字节
    // 拼成 64 位乘数；单肢 b 邻零侥幸，多肢全错）
    m.e.mov_r32_rm32(R::r10, mem(R::rdi, BIG_LIMBS));
    m.e.mul_rm(OpRm::Reg(R::r10)); // rdx:rax = ai × b[j]
    m.e.mov_r(R::rsi, R::r8);
    m.e.alu_r_rm(AluOp::Add, R::rsi, R::r9); // i+j
    m.e.shl_rm_imm8(OpRm::Reg(R::rsi), 2);
    m.e.mov_r(R::rdi, R::rsi);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rbx);
    m.e.mov_r32_rm32(R::rcx, mem(R::rdi, 0)); // res[i+j]
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::rcx);
    m.e.alu_rm_imm32(AluOp::Adc, OpRm::Reg(R::rdx), 0);
    m.e.alu_r_rm(AluOp::Add, R::rax, mem(R::rbp, -56)); // + carry
    m.e.alu_rm_imm32(AluOp::Adc, OpRm::Reg(R::rdx), 0);
    m.e.mov_rm32_r32(mem(R::rdi, 0), R::rax);
    // carry = t >> 32 = (rdx<<32) | (rax>>32)（M5b-17：曾只存 rdx 丢 rax 高半）
    m.e.mov_r(R::r10, R::rdx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 32);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r9), 1);
    m.jmp("mm_j");
    m.label("mm_jd");
    // 轮末：res[i+nb] = carry（mulmnu 赋值形）
    m.e.mov_r(R::rdi, R::r8);
    m.e.alu_r_rm(AluOp::Add, R::rdi, mem(R::r13, BIG_N)); // i+nb
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdi), R::rbx);
    m.e.mov_r(R::rcx, mem(R::rbp, -56));
    m.e.mov_rm32_r32(mem(R::rdi, 0), R::rcx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r8), 1);
    m.jmp("mm_i");
    m.label("mm_id");
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, R::r15);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.lea_r_m(R::rdi, Mem::disp(R::rbx, -16));
    m.label("mm_out");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.jmp("rt_big_norm");
}

/// rt_big_add(rdi=a, rsi=b) → rax=BigObj*（符号分派：同号幅加、异号幅减、|等|零）
fn emit_big_add(m: &mut Em) {
    m.label("rt_big_add");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_r(R::rdx, mem(R::r13, BIG_SIGN));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rcx); // a 的 sign（同号时即结果 sign）
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Ne, "ba_mix");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_add");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.e.mov_r(R::rax, R::rbx);
    m.jmp("ba_out");
    m.label("ba_mix");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Lt, "ba_bbig");
    m.jcc(Cc::Eq, "ba_eqz");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_sub");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.e.mov_r(R::rax, R::rbx);
    m.jmp("ba_out");
    m.label("ba_bbig");
    m.e.mov_r(R::rdi, R::r13);
    m.e.mov_r(R::rsi, R::r12);
    m.call("rt_mag_sub");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::r13, BIG_SIGN));
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.e.mov_r(R::rax, R::rbx);
    m.jmp("ba_out");
    m.label("ba_eqz");
    m.e.mov_r_imm32(R::rdi, 0);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.lea_r_m(R::rax, Mem::disp(R::rbx, -16));
    m.label("ba_out");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_sub(rdi=a, rsi=b) → rax=BigObj*（|a|≥|b| sign=sa；|b|>|a| sub(b,a) sign=1−sb；|等|零）
fn emit_big_sub(m: &mut Em) {
    m.label("rt_big_sub");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    // 符号分派（§六之十一笔记 4；M5b-14：半成品曾漏——异号减=幅值加，结果 sign=sa）
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_r(R::rdx, mem(R::r13, BIG_SIGN));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Ne, "bs_mix");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bs_eqz");
    m.jcc(Cc::Ge, "bs_abig");
    m.e.mov_r(R::rdi, R::r13);
    m.e.mov_r(R::rsi, R::r12);
    m.call("rt_mag_sub");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::r13, BIG_SIGN));
    m.e.mov_r_imm32(R::r14, 1);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r14), R::rcx); // 1−sb
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::r14);
    m.e.mov_r(R::rax, R::rbx);
    m.jmp("bs_out");
    m.label("bs_abig");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_sub");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.e.mov_r(R::rax, R::rbx);
    m.jmp("bs_out");
    m.label("bs_eqz");
    m.e.mov_r_imm32(R::rdi, 0);
    m.call("rt_str_new");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r_imm32(R::rcx, 0);
    m.e.mov_rm_r(mem2(R::rbx, BIG_SIGN - 16), R::rcx);
    m.e.mov_rm_r(mem2(R::rbx, BIG_N - 16), R::rcx);
    m.e.lea_r_m(R::rax, Mem::disp(R::rbx, -16));
    m.jmp("bs_out");
    // 异号：a−(−|b|) = 幅值加，sign = sa（M5b-14 补）
    m.label("bs_mix");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_add");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.e.mov_r(R::rax, R::rbx);
    m.label("bs_out");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_cmp(rdi=a, rsi=b) → rax=−1/0/1（符号→幅值；norm 形输入）
fn emit_big_cmp(m: &mut Em) {
    m.label("rt_big_cmp");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_r(R::rdx, mem(R::r13, BIG_SIGN));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::rdx);
    m.jcc(Cc::Eq, "bc_smag");
    // 异号：sa<sb（a 正 b 负）→ a>b = +1；sa>sb（a 负 b 正）→ −1。
    // 修正（S6 前置债 A）：原 Gt 极性反——a 正 b 负返回 −1（fits 判定/序比较全线错；
    // eq 语义只看零非零故 M5b 围栏未暴露——异号序比较围栏随本轮补立）
    m.e.mov_r_imm32(R::rax, 1);
    m.jcc(Cc::Lt, "bc_q");
    m.e.mov_r_imm32(R::rax, -1);
    m.jmp("bc_q");
    m.label("bc_smag");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "bc_q");
    m.e.mov_r(R::r10, mem(R::r12, BIG_SIGN));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "bc_q");
    m.e.neg_rm(OpRm::Reg(R::rax)); // 同负：幅值结论翻转
    m.label("bc_q");
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_mul(rdi=a, rsi=b) → rax=BigObj*（带符号乘：sign=sa^sb；零规范 sign=0——
/// mag_mul 尾跳 norm 已剔零置零，非零才写符号）
fn emit_big_mul(m: &mut Em) {
    m.label("rt_big_mul");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::r13, R::rsi);
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_mul");
    m.e.mov_r(R::rbx, R::rax); // normed（sign=0）
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbx, BIG_N), 0);
    m.jcc(Cc::Eq, "bm_z");
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_r(R::rdx, mem(R::r13, BIG_SIGN));
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rcx), R::rdx);
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.label("bm_z");
    m.e.mov_r(R::rax, R::rbx);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_add_i64(rdi=BigObj*, rsi=i64) → rax=新 BigObj*（LoopStep 步进/溢出升格）
fn emit_big_add_i64(m: &mut Em) {
    m.label("rt_big_add_i64");
    m.e.push_r(R::rbp);
    m.e.push_r(R::r12);
    m.e.mov_r(R::r12, R::rdi);
    m.e.mov_r(R::rdi, R::rsi);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::rsi, R::rax);
    m.e.mov_r(R::rdi, R::r12);
    m.call("rt_big_add");
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_to_f64(rdi=BigObj*) → rax=f64 位形（num-bigint to_f64 逐位移植：
/// 高 64 位窗（round-to-odd——被弃位非零则置 LSB，使二次舍入正确）→ cvtsi2sd →
/// ×2^exp；exp>1024 或乘后 inf → die MSG_TOOF64——VM ops::big_to_f64 同判同文）
fn emit_big_to_f64(m: &mut Em) {
    m.label("rt_big_to_f64");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // obj
    m.e.mov_r(R::r13, mem(R::r12, BIG_SIGN));
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ne, "tf_nz");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax)); // 零 → 0.0（norm 已 sign=0）
    m.jmp("tf_sign");
    m.label("tf_nz");
    // bits = 32n − lzcnt(zext(顶肢))——lzcnt 源零返 64，此处顶肢非零
    m.e.mov_r(R::rax, R::rcx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r12);
    m.e.mov_r(R::r14, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r14), 5);
    m.e.mov_r32_rm32(R::rdx, mem(R::rax, BIG_LIMBS));
    m.e.lzcnt_r_rm(R::rdx, OpRm::Reg(R::rdx)); // 零扩展后寄存器形（M5b-23：直读 mem 8 字节混入邻肢垃圾）
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r14), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r14), 32); // bits（M5b-20：=32(n−1)+64−lzcnt——曾漏 +32）
    m.e.mov_r_imm64(R::rax, 64);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r14), R::rax);
    m.jcc(Cc::Le, "tf_small");
    // s = (bits−64)>>5 → [rbp-40]；k = (bits−64)&31 → [rbp-48]
    m.e.mov_r(R::rax, R::r14);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 64);
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 5);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rcx); // s
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 31);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rcx); // k
                                            // r15 = limb[s] | limb[s+1]<<32（s+1 ≤ n−1 恒真）；rsi = &limb[s]（round-to-odd 复用）
    m.e.mov_r(R::rsi, mem(R::rbp, -40));
    m.e.shl_rm_imm8(OpRm::Reg(R::rsi), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rsi), R::r12);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rsi), BIG_LIMBS as i8);
    m.e.mov_r32_rm32(R::r15, mem(R::rsi, 0));
    m.e.mov_r32_rm32(R::rdx, mem(R::rsi, 4));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r15), R::rdx);
    // rdx = limb[s+2]（s+2 == n → 0）
    m.e.mov_r(R::rdx, mem(R::rbp, -40));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 2);
    m.e.alu_r_rm(AluOp::Cmp, R::rdx, mem(R::r12, BIG_N));
    m.jcc(Cc::Ae, "tf_n3");
    m.e.mov_r(R::rdx, mem(R::rbp, -40));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rdx), 2);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rdx), R::r12);
    m.e.mov_r32_rm32(R::rdx, mem(R::rdx, BIG_LIMBS));
    m.jmp("tf_shr");
    m.label("tf_n3");
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx));
    m.label("tf_shr");
    // 高 64 位窗：shrd r15, rdx, cl（cl = k）——num high_bits_to_u64 同构
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.shrd_rm_r_cl(OpRm::Reg(R::r15), R::rdx);
    // round-to-odd：limb[s] 低 k 位 + limbs[0..s) 任一非零 → r15 |= 1
    m.e.alu_r_rm(AluOp::Xor, R::rdx, OpRm::Reg(R::rdx)); // odd 累计
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Eq, "tf_ks");
    m.e.mov_r_imm32(R::r8, 1);
    m.e.shl_rm_cl(OpRm::Reg(R::r8)); // 1<<k
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r8), 1);
    m.e.mov_r32_rm32(R::r9, mem(R::rsi, 0)); // limb[s]
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::r9), R::r8);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rdx), R::r9);
    m.label("tf_ks");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx)); // j = 0
    m.label("tf_scan");
    m.e.alu_r_rm(AluOp::Cmp, R::rcx, mem(R::rbp, -40));
    m.jcc(Cc::Ae, "tf_odd");
    m.e.mov_r(R::r9, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r12);
    m.e.mov_r32_rm32(R::r9, mem(R::r9, BIG_LIMBS));
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rdx), R::r9);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("tf_scan");
    m.label("tf_odd");
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Eq, "tf_tail");
    m.e.mov_r_imm32(R::r9, 1);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r15), R::r9);
    m.jmp("tf_tail");
    m.label("tf_small");
    // bits ≤ 64：mantissa = 全值（1-2 肢）
    m.e.mov_r32_rm32(R::r15, mem(R::r12, BIG_LIMBS));
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_N), 1);
    m.jcc(Cc::Be, "tf_tail");
    m.e.mov_r32_rm32(R::rdx, mem(R::r12, BIG_LIMBS + 4));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 32);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r15), R::rdx);
    m.label("tf_tail");
    // exp = bits − fls(r15) = bits − 64 + lzcnt(r15)
    m.e.lzcnt_r_rm(R::rdx, OpRm::Reg(R::r15));
    m.e.mov_r(R::rcx, R::r14);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 64);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::rdx); // exp
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rcx), 1024);
    m.jcc(Cc::A, "tf_die"); // num: exp > MAX_EXP → inf → VM Err
                            // scale = 2^min(exp,1023)：位形 (min+1023)<<52；exp∈(960,1024] 靠乘法自然溢出
    m.e.mov_r(R::rdx, R::rcx);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rdx), 1023);
    m.jcc(Cc::Be, "tf_sc");
    m.e.mov_r_imm32(R::rdx, 1023);
    m.label("tf_sc");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rdx), 1023);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 52);
    // u64 尾数 → f64：bit63 置位（|值|≥2^63）时 cvtsi2sd 会当负数——
    // 先折半（round-to-odd 保奇，M5b-33），转完再乘 2（num-bigint 同式）
    m.e.mov_r(R::r10, R::r15);
    m.e.shr_rm_imm8(OpRm::Reg(R::r10), 63);
    m.e.mov_rm_r(mem(R::rbp, -40), R::r10); // doubled 旗
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "tf_cv");
    m.e.mov_r(R::r10, R::r15);
    m.e.shr_rm_imm8(OpRm::Reg(R::r10), 1);
    m.e.mov_r(R::r11, R::r15);
    m.e.mov_r_imm32(R::r9, 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::r11), R::r9);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r10), R::r11);
    m.e.mov_r(R::r15, R::r10);
    m.label("tf_cv");
    m.e.cvtsi2sd(X::x0, R::r15);
    m.e.mov_r(R::r10, R::rdx);
    m.e.movq_x_r(X::x1, R::r10);
    m.e.mulsd(X::x0, X::x1);
    m.e.mov_r(R::r10, mem(R::rbp, -40));
    m.e.test_rm_r(OpRm::Reg(R::r10), R::r10);
    m.jcc(Cc::Eq, "tf_nod");
    m.e.mov_r_imm64(R::r10, 0x4000_0000_0000_0000); // 2.0
    m.e.movq_x_r(X::x2, R::r10);
    m.e.mulsd(X::x0, X::x2);
    m.label("tf_nod");
    m.e.movq_r_x(R::rax, X::x0);
    // inf 后查（VM is_infinite → Err）
    m.e.mov_r(R::rdx, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rdx), 53);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rdx), 0x7FF);
    m.jcc(Cc::Eq, "tf_die");
    m.label("tf_sign");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "tf_ret");
    m.e.mov_r_imm64(R::r10, 1u64 << 63);
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rax), R::r10);
    m.label("tf_ret");
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
    m.label("tf_die");
    die_static(m, MSG_TOOF64);
}

/// rt_big_from_f64(rdi=f64 位形) → rax=BigObj*（整值精确形）或 0（非整值/非有限）
/// ＝ ops int_eq_f64 的整值前置判 × num-bigint from_f64（integer_decode + 移位）
/// 的组合逐位移植——判等专用（排序/算术走 rt_big_to_f64，两判相异勿混用）
fn emit_big_from_f64(m: &mut Em) {
    m.label("rt_big_from_f64");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 48);
    // 槽：[rbp-40]=sign [rbp-48]=e/−e [rbp-56]=k [rbp-64]=32−k [rbp-72]=w
    m.e.mov_r(R::r13, R::rdi); // 位形
    m.e.mov_r(R::rax, R::rdi);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53); // 指数场
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Eq, "ff_none"); // inf/nan
    m.e.mov_r(R::r12, R::rax); // 场
    m.e.mov_r(R::rax, R::r13);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 63);
    m.e.mov_rm_r(mem(R::rbp, -40), R::rax); // sign
    m.e.mov_r_imm64(R::r10, (1u64 << 52) - 1); // frac 掩码
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::Ne, "ff_norm");
    // 次正规：|v| < 1——仅 ±0 整值（→ 零 obj）
    m.e.mov_r(R::rax, R::r13);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::r10);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "ff_none");
    m.jmp("ff_zero");
    m.label("ff_norm");
    // m = frac | 1<<52；e = 场 − 1075
    m.e.mov_r(R::r14, R::r13);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::r14), R::r10);
    m.e.mov_r_imm64(R::r10, 1u64 << 52);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r14), R::r10);
    m.e.mov_r(R::rcx, R::r12);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rcx), 1075);
    m.e.mov_rm_r(mem(R::rbp, -48), R::rcx); // e
    m.e.test_rm_r(OpRm::Reg(R::rcx), R::rcx);
    m.jcc(Cc::Ge, "ff_pos");
    m.jmp("ff_neg"); // e < 0（rcx 仍持 e——ff_neg 起手即 neg）
    m.label("ff_pos");
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.mov_r(R::r15, R::rcx);
    m.e.shr_rm_imm8(OpRm::Reg(R::r15), 5);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::r15), 4); // nb = (e>>5)+4（e ≤ 971 → 覆盖 53+e 位）
    m.e.mov_r(R::rdi, R::r15);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::r12, R::rax); // bytes
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_rm_r(mem2(R::r12, BIG_SIGN - 16), R::rcx);
    m.e.mov_rm_r(mem2(R::r12, BIG_N - 16), R::r15);
    // 清零 nb 肢
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.label("ff_z");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r15);
    m.jcc(Cc::Ae, "ff_zd");
    m.e.mov_r(R::r9, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r12);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm32_r32(mem(R::r9, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ff_z");
    m.label("ff_zd");
    // m 入 limb[0..2]
    m.e.mov_rm32_r32(mem(R::r12, 0), R::r14);
    m.e.mov_r(R::rcx, R::r14);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 32);
    m.e.mov_rm32_r32(mem(R::r12, 4), R::rcx);
    // 字移 ws（j 自高向低：limb[j] = limb[j−ws]——降址拷贝无重叠）
    m.e.mov_r(R::r13, mem(R::rbp, -48));
    m.e.shr_rm_imm8(OpRm::Reg(R::r13), 5); // ws
    m.e.mov_r(R::rcx, R::r15); // j = nb
    m.label("ff_ws");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r13);
    m.jcc(Cc::Be, "ff_wsz");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rcx), 1);
    m.e.mov_r(R::r9, R::rcx);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r9), R::r13); // j−ws
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r12);
    m.e.mov_r32_rm32(R::rax, mem(R::r9, 0));
    m.e.mov_r(R::r10, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r12);
    m.e.mov_rm32_r32(mem(R::r10, 0), R::rax);
    m.jmp("ff_ws");
    // 低 ws 肢归零（m 原位残留）
    m.label("ff_wsz");
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.label("ff_wz");
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r13);
    m.jcc(Cc::Ae, "ff_wsd");
    m.e.mov_r(R::r9, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r12);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm32_r32(mem(R::r9, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.jmp("ff_wz");
    // 位移 k：单遍进位链（cl 两装——k 与 32−k；k=0 时 shr 32 于 zext 肢恒 0，合法）
    m.label("ff_wsd");
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 31);
    m.e.mov_rm_r(mem(R::rbp, -56), R::rcx); // k
    m.e.mov_r_imm32(R::r10, 32);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::r10), R::rcx);
    m.e.mov_rm_r(mem(R::rbp, -64), R::r10); // 32−k
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11)); // carry = 0
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem(R::rbp, -72), R::rcx); // w = 0
    m.label("ff_bs");
    m.e.mov_r(R::rcx, mem(R::rbp, -72));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rcx), R::r15);
    m.jcc(Cc::Ae, "ff_fin");
    m.e.mov_r(R::r9, R::rcx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r12);
    m.e.mov_r32_rm32(R::r10, mem(R::r9, 0)); // t（zext）
    m.e.mov_r(R::r14, R::r10);
    m.e.mov_r(R::rcx, mem(R::rbp, -56)); // cl = k
    m.e.shl_rm_cl(OpRm::Reg(R::r10)); // t<<k
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r10), R::r11); // |carry
    m.e.mov_rm32_r32(mem(R::r9, 0), R::r10);
    m.e.mov_r(R::rcx, mem(R::rbp, -64)); // cl = 32−k
    m.e.shr_rm_cl(OpRm::Reg(R::r14)); // t>>(32−k)
    m.e.mov_r(R::r11, R::r14); // 新 carry
    m.e.mov_r(R::rcx, mem(R::rbp, -72));
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 1);
    m.e.mov_rm_r(mem(R::rbp, -72), R::rcx);
    m.jmp("ff_bs");
    m.label("ff_fin");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r12, -16));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 48);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.jmp("rt_big_norm"); // 尾跳（栈已平衡）；norm 剔高零并回 rax=obj
                          // —— e < 0：整值 ⇔ m 低 −e 位为零；−e ≥ 53 恒非整值（m < 2^53）——
    m.label("ff_neg");
    m.e.neg_rm(OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem(R::rbp, -48), R::rcx); // −e
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rcx), 53);
    m.jcc(Cc::Ge, "ff_none");
    m.e.mov_r_imm32(R::r8, 1);
    m.e.shl_rm_cl(OpRm::Reg(R::r8)); // 1<<−e
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::r8), 1);
    m.e.mov_r(R::rax, R::r14);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::r8);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "ff_none");
    m.e.mov_r(R::rcx, mem(R::rbp, -48));
    m.e.shr_rm_cl(OpRm::Reg(R::r14)); // m >>= −e（幅值 ≤ 2^52 → 2 肢）
    m.e.mov_r_imm32(R::rdi, 8);
    m.call("rt_str_new");
    m.e.mov_r(R::r12, R::rax);
    m.e.mov_r(R::rcx, mem(R::rbp, -40));
    m.e.mov_rm_r(mem2(R::r12, BIG_SIGN - 16), R::rcx);
    m.e.mov_r_imm32(R::rcx, 2);
    m.e.mov_rm_r(mem2(R::r12, BIG_N - 16), R::rcx);
    m.e.mov_rm32_r32(mem(R::r12, 0), R::r14);
    m.e.mov_r(R::rcx, R::r14);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 32);
    m.e.mov_rm32_r32(mem(R::r12, 4), R::rcx);
    m.e.lea_r_m(R::rdi, Mem::disp(R::r12, -16));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 48);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.jmp("rt_big_norm");
    m.label("ff_none");
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 48);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
    m.label("ff_zero");
    m.e.mov_r_imm32(R::rdi, 0);
    m.call("rt_str_new");
    m.e.mov_r(R::r12, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem2(R::r12, BIG_SIGN - 16), R::rcx);
    m.e.mov_rm_r(mem2(R::r12, BIG_N - 16), R::rcx);
    m.e.lea_r_m(R::rax, Mem::disp(R::r12, -16));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 48);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_cmp_i64_f64(rdi=i64 x, xmm0=f64) → rax=−1/0/1（A5-B 精确序：x 与 f 的有理数比较）
/// 与 ops::cmp_i64_float 同判：|f| ≥ 2^63 按域界直判；域内截断后先比整值、再以
/// 小数部分定序（t 源于 f64、cvtsi2sd 回写恒精确）。叶函数；只触 rax/r10/xmm0/xmm1。
fn emit_cmp_i64_f64(m: &mut Em) {
    m.label("rt_cmp_i64_f64");
    // NaN 防御（语言浮点结果恒有限；防御位与 f64cmp 同判＝等号序）
    m.e.ucomisd(X::x0, X::x0);
    m.jcc(Cc::Par, "ci_eq");
    // f ≥ 2^63 → x < f
    m.e.mov_r_imm64(R::r10, 0x43E0_0000_0000_0000);
    m.e.movq_x_r(X::x1, R::r10);
    m.e.ucomisd(X::x0, X::x1);
    m.jcc(Cc::Ae, "ci_lt");
    // f < −2^63 → x > f
    m.e.mov_r_imm64(R::r10, 0xC3E0_0000_0000_0000);
    m.e.movq_x_r(X::x1, R::r10);
    m.e.ucomisd(X::x0, X::x1);
    m.jcc(Cc::B, "ci_gt");
    // 域内：t = trunc(f)（|t| ≤ 2^63，cvttsd2si 精确）
    m.e.cvttsd2si(R::rax, X::x0);
    m.e.alu_r_rm(AluOp::Cmp, R::rdi, OpRm::Reg(R::rax));
    m.jcc(Cc::Lt, "ci_lt");
    m.jcc(Cc::Gt, "ci_gt");
    // x == t：小数部分定序（f 正非整值 → x < f；f 负非整值 → x > f）
    m.e.cvtsi2sd(X::x1, R::rax);
    m.e.ucomisd(X::x0, X::x1);
    m.jcc(Cc::A, "ci_lt");
    m.jcc(Cc::B, "ci_gt");
    m.label("ci_eq");
    m.e.mov_r_imm32(R::rax, 0);
    m.e.ret();
    m.label("ci_lt");
    m.e.mov_r_imm32(R::rax, -1);
    m.e.ret();
    m.label("ci_gt");
    m.e.mov_r_imm32(R::rax, 1);
    m.e.ret();
}

/// rt_cmp_big_f64(rdi=BigObj*, xmm0=f64) → rax=−1/0/1（A5-B 精确序）
/// 与 ops::cmp_big_float 同判：整值浮点 → from_f64 精确形 → big_cmp；
/// 非整值浮点（必 |f| < 2^52）→ 位长分流：|x| ≥ 2^52 按 x 符号定序，
/// 否则 to_i64（|x| < 2^52 必在域内）后 cvtsi2sd 无损精确比。
fn emit_cmp_big_f64(m: &mut Em) {
    m.label("rt_cmp_big_f64");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.mov_r(R::rbx, R::rdi); // BigObj*
    m.e.movq_r_x(R::r12, X::x0); // f 位形（跨调用保存）
                                 // 非有限防御（语言不可达）：指数场 0x7FF → NaN 0 / ±inf 按符号
    m.e.mov_r(R::rax, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Ne, "cbf_fin");
    m.e.mov_r(R::rax, R::r12);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 12);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "cbf_eq"); // NaN → 等号序
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::S, "cbf_gt"); // −inf → x > f
    m.jmp("cbf_lt"); // +inf → x < f
    m.label("cbf_fin");
    // 整值浮点：from_f64 精确形直比
    m.e.mov_r(R::rdi, R::r12);
    m.call("rt_big_from_f64");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Eq, "cbf_ni");
    m.e.mov_r(R::rdi, R::rbx);
    m.e.mov_r(R::rsi, R::rax);
    m.call("rt_big_cmp");
    m.jmp("cbf_ret");
    m.label("cbf_ni");
    // 非整值 ⟹ |f| < 2^52
    m.e.mov_r(R::rdi, R::rbx);
    m.call("rt_big_bitlen");
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 52);
    m.jcc(Cc::A, "cbf_huge");
    m.e.mov_r(R::rdi, R::rbx);
    m.call("rt_big_to_i64"); // r11 = i64（|x| < 2^52 必可收窄）
    m.e.movq_x_r(X::x0, R::r12); // 恢复 f（跨调用）
    m.e.cvtsi2sd(X::x1, R::r11);
    m.e.ucomisd(X::x1, X::x0);
    m.jcc(Cc::B, "cbf_lt");
    m.jcc(Cc::A, "cbf_gt");
    // x == trunc(f)：f 非整值 → 按 f 符号定序
    m.e.test_rm_r(OpRm::Reg(R::r12), R::r12);
    m.jcc(Cc::S, "cbf_gt");
    m.jmp("cbf_lt");
    m.label("cbf_huge");
    // |x| ≥ 2^52 > |f|：按 x 符号
    m.e.mov_r(R::rax, mem(R::rbx, BIG_SIGN));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "cbf_lt"); // x < 0 → x < f
    m.jmp("cbf_gt");
    m.label("cbf_eq");
    m.e.mov_r_imm32(R::rax, 0);
    m.jmp("cbf_ret");
    m.label("cbf_lt");
    m.e.mov_r_imm32(R::rax, -1);
    m.jmp("cbf_ret");
    m.label("cbf_gt");
    m.e.mov_r_imm32(R::rax, 1);
    m.label("cbf_ret");
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_mag_divmod(rdi=a, rsi=b) → rax=商 BigObj*, rdx=余 BigObj*（纯幅值，b≠0 调用方保证）
/// 逐位恢复除法：商位 = bits(a) 次迭代（rem=rem<<1|bit_i(a)；rem≥b 则减并置商位）——
/// O(bits×n) 肢运算，题集规模（≤数千比特）即验即过；Knuth D 留性能期再议（§六之十一）
/// rt_mag_divmod(rdi=a, rsi=b) → rax=商 BigObj*, rdx=余 BigObj*（纯幅值，b≠0 调用方保证）
/// 逐位恢复除法（M5b-22 撤稿重写——前三版分别死于 bits 公式/比较上界/暗雷）：
///   rem（nb+1 肢）= 0；q（na 肢）= 0
///   for i = bits(a)−1 downto 0:
///     rem = rem<<1 | bit_i(a)   （w2 自低位到高位，carry 链）
///     若 rem ≥ b：rem −= b；q |= 1<<i
/// 寄存器规划（全程不变）：r12=a obj、r13=b obj、r14=rem bytes、r15=q bytes；
/// 槽：[rbp-48]=i、[rbp-56]=nb、[rbp-64]=nb+1（rem 肢数）；rbx=环内游标、r11=carry
/// bits = 32(n−1) + (64 − lzcnt(zext(顶肢)))（M5b-20 公式）
fn emit_mag_divmod(m: &mut Em) {
    m.label("rt_mag_divmod");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 64);
    m.e.mov_r(R::r12, R::rdi); // a obj
    m.e.mov_r(R::r13, R::rsi); // b obj
                               // a < b → (0, copy(a))
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_cmp");
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::S, "md_lt");
    // nb 常量落槽
    m.e.mov_r(R::rax, mem(R::r13, BIG_N)); // nb
    m.e.mov_rm_r(mem(R::rbp, -72), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rax), 1); // nb+1
    m.e.mov_rm_r(mem(R::rbp, -80), R::rax);
    // bits(a)：32(n−1) + 64 − lzcnt(zext(顶肢))
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N)); // na
    m.e.mov_r(R::rax, R::rcx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r12);
    m.e.mov_r32_rm32(R::rdx, mem(R::rax, BIG_LIMBS));
    m.e.lzcnt_r_rm(R::rdx, OpRm::Reg(R::rdx)); // 零扩展后寄存器形（M5b-23：直读 mem 8 字节混入邻肢垃圾）
    m.e.mov_r(R::rax, R::rcx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 5); // 32(n−1)
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rax), 64);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rdx); // bits
    m.e.mov_rm_r(mem(R::rbp, -64), R::rax);
    // 分配 rem（nb+1 肢）与 q（na 肢）
    m.e.mov_r(R::rdi, mem(R::rbp, -80));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::r14, R::rax); // rem bytes
    m.e.mov_r(R::rdi, mem(R::r12, BIG_N));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax); // q bytes
                               // rem/q 头：sign=0；N=肢数（清零环依赖 N——先写头再清零）
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem2(R::r14, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, mem(R::rbp, -80));
    m.e.mov_rm_r(mem2(R::r14, BIG_N - 16), R::rcx);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem2(R::r15, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N));
    m.e.mov_rm_r(mem2(R::r15, BIG_N - 16), R::rcx);
    // 清零 rem（nb+1 肢）与 q（na 肢）——计数走槽（M5b-24：对象头 N 会被
    // str_new 的 len 覆盖——rem 的头写虽在分配后，但其内存与 len 头重叠区
    // 曾被后续分配踩；统一 [rbp-88]=remN、[rbp-96]=qN 槽驱动）
    m.e.mov_r(R::rax, mem(R::rbp, -80));
    m.e.mov_rm_r(mem(R::rbp, -104), R::rax); // remN = nb+1（M5b-25：−88/−96 撞 call 返址——帧底 rbp−80，返址在 −88/−96）
    m.e.mov_r(R::rax, mem(R::r12, BIG_N));
    m.e.mov_rm_r(mem(R::rbp, -112), R::rax); // qN = na
    m.e.alu_r_rm(AluOp::Xor, R::rbx, OpRm::Reg(R::rbx));
    m.label("md_zr");
    m.e.alu_r_rm(AluOp::Cmp, R::rbx, mem(R::rbp, -104));
    m.jcc(Cc::Ae, "md_zq");
    m.e.mov_r(R::r9, R::rbx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r14);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm32_r32(mem(R::r9, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rbx), 1);
    m.jmp("md_zr");
    m.label("md_zq");
    m.e.alu_r_rm(AluOp::Xor, R::rbx, OpRm::Reg(R::rbx));
    m.label("md_zqa");
    m.e.alu_r_rm(AluOp::Cmp, R::rbx, mem(R::rbp, -112));
    m.jcc(Cc::Ae, "md_loop");
    m.e.mov_r(R::r9, R::rbx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r15);
    m.e.alu_r_rm(AluOp::Xor, R::rax, OpRm::Reg(R::rax));
    m.e.mov_rm32_r32(mem(R::r9, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rbx), 1);
    m.jmp("md_zqa");
    // —— 主循环：i 自 bits−1 递减至 0（[rbp-48]）——
    m.label("md_loop");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbp, -64), 0);
    m.jcc(Cc::Eq, "md_end");
    m.e.alu_rm_imm8(AluOp::Sub, mem(R::rbp, -64), 1);
    m.e.mov_r(R::rax, mem(R::rbp, -64)); // i
                                         // bit = (a.limbs[i>>5] >> (i&31)) & 1
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 5);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r12);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), BIG_LIMBS as i8);
    m.e.mov_r32_rm32(R::rdx, mem(R::rcx, 0));
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 31);
    m.e.shr_rm_cl(OpRm::Reg(R::rdx));
    m.e.mov_r_imm32(R::r10, 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rdx), R::r10); // bit
                                                         // rem = rem<<1 | bit（w2 = 0..nb，carry 链）
    m.e.mov_r(R::r11, R::rdx); // carry = bit
    m.e.alu_r_rm(AluOp::Xor, R::rbx, OpRm::Reg(R::rbx));
    m.label("md_sh");
    m.e.alu_r_rm(AluOp::Cmp, R::rbx, mem(R::rbp, -80));
    m.jcc(Cc::A, "md_shd");
    m.e.mov_r(R::r9, R::rbx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r14);
    m.e.mov_r32_rm32(R::rax, mem(R::r9, 0)); // t（zext）
    m.e.mov_r(R::rdx, R::rax);
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 1);
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rdx), R::r11);
    m.e.mov_rm32_r32(mem(R::r9, 0), R::rdx);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 31);
    m.e.mov_r(R::r11, R::rax); // 新 carry
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rbx), 1);
    m.jmp("md_sh");
    // —— rem ≥ b？——
    m.label("md_shd");
    // 顶肢（rem.limb[nb]）非零 → rem ≥ 2^(32·nb) > b
    m.e.mov_r(R::rax, mem(R::rbp, -72)); // nb
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r14);
    m.e.mov_r32_rm32(R::rax, mem(R::rax, 0));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "md_sub");
    // 逐肢比 nb−1..0（全等 → md_sub）
    m.e.mov_r(R::rbx, mem(R::rbp, -72)); // nb
    m.label("md_cmpl");
    m.e.test_rm_r(OpRm::Reg(R::rbx), R::rbx);
    m.jcc(Cc::Eq, "md_sub");
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rbx), 1);
    m.e.mov_r(R::r9, R::rbx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r14);
    m.e.mov_r32_rm32(R::rax, mem(R::r9, 0)); // rem 肢
    m.e.mov_r(R::r10, R::rbx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r13);
    m.e.mov_r32_rm32(R::rdx, mem(R::r10, BIG_LIMBS)); // b 肢
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rdx);
    m.jcc(Cc::A, "md_sub");
    m.jcc(Cc::B, "md_nos");
    m.jmp("md_cmpl"); // 相等——续比
                      // rem −= b（借位链，w2 = 0..nb−1）
    m.label("md_sub");
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11)); // borrow = 0
    m.e.alu_r_rm(AluOp::Xor, R::rbx, OpRm::Reg(R::rbx));
    m.label("md_sb");
    // 上界 nb+1（含 rem 顶肢——b 越界肢零扩展取 0；M5b-27：曾只到 nb，顶肢残留
    // 致「顶肢非零→rem≥b」恒真，每轮空减、商虚大）
    m.e.alu_r_rm(AluOp::Cmp, R::rbx, mem(R::rbp, -80));
    m.jcc(Cc::Ae, "md_qb");
    m.e.mov_r(R::r9, R::rbx);
    m.e.shl_rm_imm8(OpRm::Reg(R::r9), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r9), R::r14);
    m.e.mov_r32_rm32(R::rax, mem(R::r9, 0)); // t = rem 肢
    m.e.mov_r(R::r10, R::rbx);
    // D098：b 只有 nb 肢——rem 顶肢轮（i==nb）b 视 0（曾读 b[nb] 越出对象界，
    // bump 新页恰零故未爆；M5b-27 注「越界肢零扩展取 0」与实现不符——零扩展
    // 只是 32→64 位装载语义，不豁免越界）
    m.e.alu_r_rm(AluOp::Cmp, R::rbx, mem(R::rbp, -72));
    m.jcc(Cc::B, "md_bok");
    m.e.mov_r_imm32(R::rdx, 0);
    m.jmp("md_bgd");
    m.label("md_bok");
    m.e.shl_rm_imm8(OpRm::Reg(R::r10), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::r10), R::r13);
    m.e.mov_r32_rm32(R::rdx, mem(R::r10, BIG_LIMBS)); // b 肢
    m.label("md_bgd");
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::rdx);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rax), R::r11);
    m.jcc(Cc::S, "md_sbb");
    m.e.alu_r_rm(AluOp::Xor, R::r11, OpRm::Reg(R::r11));
    m.jmp("md_sbs");
    m.label("md_sbb");
    m.e.mov_r_imm64(R::r10, 0x1_0000_0000);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r10);
    m.e.mov_r_imm32(R::r11, 1);
    m.label("md_sbs");
    m.e.mov_rm32_r32(mem(R::r9, 0), R::rax);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rbx), 1);
    m.jmp("md_sb");
    // 置商位：q |= 1<<(i&31)（word = i>>5）
    m.label("md_qb");
    m.e.mov_r(R::rax, mem(R::rbp, -64)); // i
    m.e.mov_r(R::rcx, R::rax);
    m.e.alu_rm_imm8(AluOp::And, OpRm::Reg(R::rcx), 31);
    m.e.mov_r_imm32(R::r10, 1);
    m.e.shl_rm_cl(OpRm::Reg(R::r10)); // 1<<bit
    m.e.mov_r(R::rcx, R::rax);
    m.e.shr_rm_imm8(OpRm::Reg(R::rcx), 5);
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rcx), R::r15);
    m.e.mov_r32_rm32(R::rax, mem(R::rcx, 0));
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::rax), R::r10);
    m.e.mov_rm32_r32(mem(R::rcx, 0), R::rax);
    m.jmp("md_loop");
    m.label("md_nos");
    m.jmp("md_loop");
    // 收尾：norm q → 槽存；norm r → rdx；rax = q
    m.label("md_end");
    m.e.lea_r_m(R::rdi, Mem::disp(R::r15, -16));
    m.call("rt_big_norm");
    m.e.mov_r(R::rbx, R::rax); // q obj
    m.e.lea_r_m(R::rdi, Mem::disp(R::r14, -16));
    m.call("rt_big_norm");
    m.e.mov_r(R::rdx, R::rax); // r obj
    m.e.mov_r(R::rax, R::rbx);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 64);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
    // a < b：q = 0；r = copy(a)
    m.label("md_lt");
    m.e.mov_r_imm32(R::rdi, 0);
    m.call("rt_str_new");
    m.e.mov_r(R::r15, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem2(R::r15, BIG_SIGN - 16), R::rcx);
    m.e.mov_rm_r(mem2(R::r15, BIG_N - 16), R::rcx);
    m.e.mov_r(R::rdi, mem(R::r12, BIG_N));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdi), 2);
    m.call("rt_str_new");
    m.e.mov_r(R::r14, R::rax);
    m.e.alu_r_rm(AluOp::Xor, R::rcx, OpRm::Reg(R::rcx));
    m.e.mov_rm_r(mem2(R::r14, BIG_SIGN - 16), R::rcx);
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N));
    m.e.mov_rm_r(mem2(R::r14, BIG_N - 16), R::rcx);
    m.e.mov_r(R::rdi, R::r14);
    m.e.lea_r_m(R::rsi, Mem::disp(R::r12, BIG_LIMBS));
    m.e.mov_r(R::rdx, mem(R::r12, BIG_N));
    m.e.shl_rm_imm8(OpRm::Reg(R::rdx), 2);
    m.call("rt_memcpy");
    m.e.lea_r_m(R::rax, Mem::disp(R::r15, -16));
    m.e.lea_r_m(R::rdx, Mem::disp(R::r14, -16));
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 64);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_big_divmod(rdi=a, rsi=b) → rax=商 BigObj*, rdx=余 BigObj*
/// （ops.rs IntDiv|Mod 的 BigInt 域逐条：trunc 商余 → 符号（q=sa^sb、r=sa）→
/// 余非零且与除数异号 → q−1 / r+y；b==0 → die 除以零——VM 同序同文）
fn emit_big_divmod(m: &mut Em) {
    m.label("rt_big_divmod");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::rbx);
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.push_r(R::r15);
    m.e.alu_rm_imm32(AluOp::Sub, OpRm::Reg(R::rsp), 16);
    m.e.mov_r(R::r12, R::rdi); // a
    m.e.mov_r(R::r13, R::rsi); // b
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r13, BIG_N), 0);
    m.jcc(Cc::Ne, "dm_ok");
    die_static(m, MSG_DIV0);
    m.label("dm_ok");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_mag_divmod");
    m.e.mov_r(R::rbx, R::rax); // q（幅值）
    m.e.mov_r(R::r14, R::rdx); // r（幅值）
                               // 符号：q n>0 → sa^sb；r n>0 → sa
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::rbx, BIG_N), 0);
    m.jcc(Cc::Eq, "dm_rs");
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_r(R::rdx, mem(R::r13, BIG_SIGN));
    m.e.alu_rm_r(AluOp::Xor, OpRm::Reg(R::rcx), R::rdx);
    m.e.mov_rm_r(mem(R::rbx, BIG_SIGN), R::rcx);
    m.label("dm_rs");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r14, BIG_N), 0);
    m.jcc(Cc::Eq, "dm_adj");
    m.e.mov_r(R::rcx, mem(R::r12, BIG_SIGN));
    m.e.mov_rm_r(mem(R::r14, BIG_SIGN), R::rcx);
    // floor 调整：r≠0 且 sa≠sb → q = q−1；r = r+b（VM 同式）
    m.label("dm_adj");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r14, BIG_N), 0);
    m.jcc(Cc::Eq, "dm_fin");
    m.e.mov_r(R::rax, mem(R::r12, BIG_SIGN));
    m.e.mov_r(R::rcx, mem(R::r13, BIG_SIGN));
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Eq, "dm_fin");
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::r15, R::rax); // 1
    m.e.mov_r(R::rdi, R::rbx);
    m.e.mov_r(R::rsi, R::r15);
    m.call("rt_big_sub");
    m.e.mov_r(R::rbx, R::rax);
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_big_add");
    m.e.mov_r(R::r14, R::rax);
    m.label("dm_fin");
    m.e.mov_r(R::rax, R::rbx);
    m.e.mov_r(R::rdx, R::r14);
    m.e.alu_rm_imm32(AluOp::Add, OpRm::Reg(R::rsp), 16);
    m.e.pop_r(R::r15);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbx);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_pow_bin(rdi=底 BigObj*, rsi=exp u64——est 守卫已过) → rax=BigObj*
/// （带符号快速幂：rt_big_mul 全程——负底奇偶由二进制幂天然覆盖）
fn emit_pow_bin(m: &mut Em) {
    m.label("rt_pow_bin");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.mov_r(R::r12, R::rdi); // base
    m.e.mov_r(R::r13, R::rsi); // exp
    m.e.mov_r_imm32(R::rdi, 1);
    m.call("rt_big_from_i64");
    m.e.mov_r(R::r14, R::rax); // acc
    m.label("pb_lp");
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Eq, "pb_dn");
    m.e.mov_r(R::rax, R::r13);
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Eq, "pb_sqr");
    m.e.mov_r(R::rdi, R::r14);
    m.e.mov_r(R::rsi, R::r12);
    m.call("rt_big_mul");
    m.e.mov_r(R::r14, R::rax);
    m.label("pb_sqr");
    m.e.shr_rm_imm8(OpRm::Reg(R::r13), 1);
    m.jcc(Cc::Eq, "pb_dn"); // 指数耗尽——免尾乘
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r12);
    m.call("rt_big_mul");
    m.e.mov_r(R::r12, R::rax);
    m.jmp("pb_lp");
    m.label("pb_dn");
    m.e.mov_r(R::rax, R::r14);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_pow_b(rdi=底 BigObj*, rsi=exp i64) → rax=tag, rdx=pay（big 底：
/// 负指数→powf 缓付；0/±1 特例；bits=32(n−1)+32−clz32(顶肢)；est 128 位同式 → bin）
fn emit_pow_b(m: &mut Em) {
    m.label("rt_pow_b");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.mov_r(R::r12, R::rdi); // base
    m.e.mov_r(R::r13, R::rsi); // exp
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Ge, "pbb_ok");
    // —— M7：BIG 底负指数 → to_f64 + 快速幂倒数（VM powf_neg 同构逐位——D393 改走半指数）——
    m.e.mov_r(R::rdi, R::r12); // BigObj*
    m.call("rt_big_to_f64"); // rax = f64 位形
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r13);
    m.e.neg_rm(OpRm::Reg(R::rsi)); // 幅值
    m.call("rt_powf_neg");
    // chk：inf/NaN → 浮点结果溢出（VM chk 同构）
    m.e.movq_r_x(R::r10, X::x0);
    m.e.mov_r(R::rax, R::r10);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Ne, "pbb_neg_ok");
    die_static(m, MSG_FLTOVF);
    m.label("pbb_neg_ok");
    m.e.movq_r_x(R::rdx, X::x0);
    m.e.mov_r_imm32(R::rax, TAG_FLT as i32);
    m.jmp("pbb_ret");
    m.label("pbb_ok");
    // 底 0：exp==0 → 1；否则 0
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_N), 0);
    m.jcc(Cc::Ne, "pbb_b1");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.test_rm_r(OpRm::Reg(R::r13), R::r13);
    m.jcc(Cc::Ne, "pbb_ret");
    m.e.mov_r_imm32(R::rdx, 1); // 0^0
    m.jmp("pbb_ret");
    m.label("pbb_b1");
    // 底 ±1（n==1 且 limb0==1）
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_N), 1);
    m.jcc(Cc::Ne, "pbb_gen");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_LIMBS), 1);
    m.jcc(Cc::Ne, "pbb_gen");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_SIGN), 0);
    m.jcc(Cc::Eq, "pbb_one"); // 1^x = 1
                              // (−1)^exp：偶→1 奇→−1
    m.e.mov_r(R::rax, R::r13);
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r_imm32(R::rdx, -1);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "pbb_m1r");
    m.e.mov_r_imm32(R::rdx, 1);
    m.label("pbb_m1r");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("pbb_ret");
    m.label("pbb_one");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_r_imm32(R::rdx, 1);
    m.jmp("pbb_ret");
    // 通用：bits → est（128 位）→ bin
    m.label("pbb_gen");
    m.e.mov_r(R::rcx, mem(R::r12, BIG_N));
    m.e.mov_r(R::rax, R::rcx);
    m.e.alu_rm_imm8(AluOp::Sub, OpRm::Reg(R::rax), 1);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.alu_rm_r(AluOp::Add, OpRm::Reg(R::rax), R::r12);
    m.e.mov_r32_rm32(R::rdx, mem(R::rax, BIG_LIMBS));
    m.e.lzcnt_r_rm(R::rdx, OpRm::Reg(R::rdx)); // 零扩展后寄存器形（M5b-23：直读 mem 8 字节混入邻肢垃圾）
    m.e.shl_rm_imm8(OpRm::Reg(R::rcx), 5);
    m.e.alu_rm_r(AluOp::Sub, OpRm::Reg(R::rcx), R::rdx);
    m.e.alu_rm_imm8(AluOp::Add, OpRm::Reg(R::rcx), 32); // bits（M5b-20 同式）
    m.e.mov_r(R::rax, R::rcx);
    m.e.mul_rm(OpRm::Reg(R::r13)); // rdx:rax = bits×exp
    m.e.test_rm_r(OpRm::Reg(R::rdx), R::rdx);
    m.jcc(Cc::Ne, "pbb_dst");
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 2);
    m.e.mov_r_imm32(R::rcx, 1000000);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::rax), R::rcx);
    m.jcc(Cc::Be, "pbb_go");
    m.label("pbb_dst");
    die_static(m, MSG_POW_EST);
    m.label("pbb_go");
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r13);
    m.call("rt_pow_bin");
    m.e.mov_r(R::rdx, R::rax);
    m.e.mov_r_imm32(R::rax, TAG_BIG as i32);
    m.label("pbb_ret");
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

/// rt_pow_eb(rdi=底 BigObj*, rsi=指数 BigObj*) → rax=tag, rdx=pay（big 指数——
/// VM 同序：指数负→powf 缓付；底 0/±1 特例先行；指数 n≥2 → est 恒超（结果过大）；
/// n==0 → x^0=1；n==1 → 尾跳 rt_pow_b（v=limb0，est/bits 守卫在彼处复验））
fn emit_pow_eb(m: &mut Em) {
    m.label("rt_pow_eb");
    m.e.push_r(R::rbp);
    m.e.mov_r(R::rbp, OpRm::Reg(R::rsp));
    m.e.push_r(R::r12);
    m.e.push_r(R::r13);
    m.e.push_r(R::r14);
    m.e.mov_r(R::r12, R::rdi); // base
    m.e.mov_r(R::r13, R::rsi); // exp
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r13, BIG_SIGN), 0);
    m.jcc(Cc::Eq, "peb_ok");
    // 负 BIG 指数：VM ops::pow 负指数最先——|exp| ≤ 2^63 → Float(chk(powf_neg(base_f64, |exp|)))（D393）；
    // |exp| > 2^63 → 「指数过大」。曾无条件 die（4 ^ 文转数(【-2】) 树/VM 0.0625 而原生死）。
    // r14=|exp|（u64 幅值）；n>2 或 n==2 且 高肢>0x80000000 或 ==0x80000000 而低肢≠0 → 超界
    m.e.mov_r32_rm32(R::rax, mem(R::r13, BIG_N));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "peb_neg_nz");
    m.e.mov_r_imm32(R::r14, 0); // 防御：负零无肢→|exp|=0
    m.jmp("peb_neg_mag");
    m.label("peb_neg_nz");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 2);
    m.jcc(Cc::A, "peb_neg_over");
    m.e.alu_rm_imm8(AluOp::Cmp, OpRm::Reg(R::rax), 1);
    m.jcc(Cc::A, "peb_neg2");
    m.e.mov_r32_rm32(R::r14, mem(R::r13, BIG_LIMBS));
    m.jmp("peb_neg_mag");
    m.label("peb_neg2");
    m.e.mov_r32_rm32(R::r14, mem(R::r13, BIG_LIMBS + 4));
    m.e.mov_r_imm64(R::rcx, 0x8000_0000);
    m.e.alu_rm_r(AluOp::Cmp, OpRm::Reg(R::r14), R::rcx);
    m.jcc(Cc::A, "peb_neg_over");
    m.jcc(Cc::B, "peb_neg2_lo");
    m.e.mov_r32_rm32(R::rax, mem(R::r13, BIG_LIMBS));
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "peb_neg_over");
    m.label("peb_neg2_lo");
    m.e.shl_rm_imm8(OpRm::Reg(R::r14), 32);
    m.e.mov_r32_rm32(R::rax, mem(R::r13, BIG_LIMBS));
    m.e.alu_rm_r(AluOp::Or, OpRm::Reg(R::r14), R::rax);
    m.jmp("peb_neg_mag");
    m.label("peb_neg_over");
    die_static(m, MSG_POW_EXP);
    m.label("peb_neg_mag");
    m.e.mov_r(R::rdi, R::r12);
    m.call("rt_big_to_f64"); // rax = 底 f64 位形（域外 die 同 VM big_to_f64）
    m.e.mov_r(R::rdi, R::rax);
    m.e.mov_r(R::rsi, R::r14);
    m.call("rt_powf_neg"); // xmm0 = base^(−|exp|)（D393：全幅幂上溢时改走半指数）
    // chk：exp 全 1（inf/NaN）→ 浮点结果溢出（rt_pow 负臂同判）
    m.e.movq_r_x(R::r10, X::x0);
    m.e.mov_r(R::rax, R::r10);
    m.e.shl_rm_imm8(OpRm::Reg(R::rax), 1);
    m.e.shr_rm_imm8(OpRm::Reg(R::rax), 53);
    m.e.alu_rm_imm32(AluOp::Cmp, OpRm::Reg(R::rax), 0x7FF);
    m.jcc(Cc::Ne, "peb_neg_ok");
    die_static(m, MSG_FLTOVF);
    m.label("peb_neg_ok");
    m.e.movq_r_x(R::rdx, X::x0);
    m.e.mov_r_imm32(R::rax, TAG_FLT as i32);
    m.jmp("peb_ret");
    m.label("peb_ok");
    // 底 0：exp n==0 ? 1 : 0
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_N), 0);
    m.jcc(Cc::Ne, "peb_b1");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_r_imm32(R::rdx, 0);
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r13, BIG_N), 0);
    m.jcc(Cc::Ne, "peb_ret");
    m.e.mov_r_imm32(R::rdx, 1); // 0^0
    m.jmp("peb_ret");
    m.label("peb_b1");
    // 底 ±1（n==1 且 limb0==1）
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_N), 1);
    m.jcc(Cc::Ne, "peb_gen");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_LIMBS), 1);
    m.jcc(Cc::Ne, "peb_gen");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r12, BIG_SIGN), 0);
    m.jcc(Cc::Eq, "peb_one"); // 1^huge = 1（特例先于指数域——VM 同序）
                              // (−1)^exp：exp n==0（偶）→1；limb0&1 奇→−1
    m.e.mov_r_imm32(R::rdx, 1);
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r13, BIG_N), 0);
    m.jcc(Cc::Eq, "peb_m1r");
    m.e.mov_r32_rm32(R::rax, mem(R::r13, BIG_LIMBS));
    m.e.mov_r_imm32(R::rcx, 1);
    m.e.alu_rm_r(AluOp::And, OpRm::Reg(R::rax), R::rcx);
    m.e.mov_r_imm32(R::rdx, -1);
    m.e.test_rm_r(OpRm::Reg(R::rax), R::rax);
    m.jcc(Cc::Ne, "peb_m1r");
    m.e.mov_r_imm32(R::rdx, 1);
    m.label("peb_m1r");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.jmp("peb_ret");
    m.label("peb_one");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_r_imm32(R::rdx, 1);
    m.jmp("peb_ret");
    m.label("peb_gen");
    // x^0 = 1；n≥2 → est 恒超（bits≥1 × ≥2^32 / 4 > 1e6）
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r13, BIG_N), 0);
    m.jcc(Cc::Ne, "peb_n");
    m.e.mov_r_imm32(R::rax, TAG_INT as i32);
    m.e.mov_r_imm32(R::rdx, 1);
    m.jmp("peb_ret");
    m.label("peb_n");
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r13, BIG_N), 2);
    m.jcc(Cc::B, "peb_v"); // n ≤ 1：值 < 2^32，直转 rt_pow_b（彼处自围栏）
    m.e.alu_rm_imm8(AluOp::Cmp, mem(R::r13, BIG_N), 2);
    m.jcc(Cc::Ne, "peb_exp"); // n ≥ 3：值 ≥ 2^64 超 u64 域 → 指数过大（VM to_u64 先于 est）
    die_static(m, MSG_POW_EST); // n == 2：值 < 2^64 但 est 恒超（bits≥1 × ≥2^32 / 4 > 1e6）
    m.label("peb_exp");
    die_static(m, MSG_POW_EXP);
    m.label("peb_v");
    m.e.mov_r32_rm32(R::r14, mem(R::r13, BIG_LIMBS)); // v = limb0（< 2^32）
    m.e.mov_r(R::rdi, R::r12);
    m.e.mov_r(R::rsi, R::r14);
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.jmp("rt_pow_b"); // 尾跳（栈已平衡）
    m.label("peb_ret");
    m.e.pop_r(R::r14);
    m.e.pop_r(R::r13);
    m.e.pop_r(R::r12);
    m.e.pop_r(R::rbp);
    m.e.ret();
}

#[cfg(test)]
mod d323_tests {
    use super::*;

    fn has(bytes: &[u8], pat: &[u8]) -> bool {
        bytes.windows(pat.len()).any(|w| w == pat)
    }

    #[test]
    fn d323_bump_guard_shape() {
        // D323：bump_block 必须先做「剩余字节」检查，再进入 16 对齐路径；
        // 这里钉住 41/57 两条守卫指令与 bp_oom/bp_ok 双标签，防止只改 Rust
        // 或只改 cgen 一侧时静默退回旧形。
        let mut m = Em::new();
        let start = m.e.len();
        bump_block(&mut m, "d323");
        let bytes = &m.e.b[start as usize..];
        assert!(has(bytes, &[0x29, 0xCA]), "缺 sub r10, rcx（剩余字节）");
        assert!(has(bytes, &[0x4C, 0x39, 0xD7]), "缺 cmp rdi, r10");
        assert!(m.labels.contains_key("bp_oomd323"), "缺 bp_oom 标签");
        assert!(m.labels.contains_key("bp_okd323"), "缺 bp_ok 标签");
        assert!(m.ldd("bp_oomd323") < m.ldd("bp_okd323"), "OOM 目标须在成功标签前");

        let mut n = Em::new();
        let start = n.e.len();
        emit_str_new(&mut n);
        let bytes = &n.e.b[start as usize..];
        assert!(has(bytes, &[0x29, 0xCA]), "rt_str_new 缺 sub r10, rcx");
        assert!(has(bytes, &[0x4C, 0x39, 0xD7]), "rt_str_new 缺 cmp rdi, r10");
        assert!(n.labels.contains_key("sn_oom"), "rt_str_new 缺 sn_oom");
        assert!(n.ldd("sn_oom") < n.ldd("sn_ok"), "sn_oom 须在 sn_ok 前");
    }
}

#[cfg(test)]
mod d324_tests {
    use super::*;

    #[test]
    fn d324_str_cat_carry_shape() {
        // D324：拼接长度加总必须先看进位（Go concatstrings 的 l+n<l 同判），
        // 再进 rt_str_new；缺 sc_oom 标签即说明只改了一半（cgen 镜像会漂）。
        let mut m = Em::new();
        emit_str_cat(&mut m);
        assert!(m.labels.contains_key("sc_oom"), "rt_str_cat 缺 sc_oom 进位出口");
        assert!(
            m.ldd("sc_oom") > m.ldd("rt_str_cat"),
            "sc_oom 须在函数体内（标签序异常）"
        );
    }
}

#[cfg(test)]
mod d326_tests {
    use super::*;

    #[test]
    fn d326_big_index_diag_shape() {
        // D326：BIG 收不得时必须走 rt_die_ix_big（保留 BigObj* 原值），
        // 不得再把 i64::MAX 写回 idx 槽后复用 rt_die_ix。
        let mut m = Em::new();
        emit_die_ix(&mut m);
        assert!(m.labels.contains_key("rt_die_ix_big"), "缺 rt_die_ix_big");
        assert!(
            m.ldd("rt_die_ix_big") > m.ldd("rt_die_ix"),
            "rt_die_ix_big 须在 rt_die_ix 之后（独立入口）"
        );
    }
}

#[cfg(test)]
mod d325_tests {
    use super::*;

    fn has(bytes: &[u8], pat: &[u8]) -> bool {
        bytes.windows(pat.len()).any(|w| w == pat)
    }

    #[test]
    fn d325_alloc_surface_guard_shape() {
        // D325：x86 分配面剩余量守卫。rt_str_grow 快臂必须先看长度加总进位，
        // 再比「HeapEnd−x」；cell/closure 先量剩余量再算 size。缺任一 OOM 标签
        // 即说明只改了 Rust 或只改了 cgen.tsnow 一侧。
        let mut g = Em::new();
        let start = g.e.len();
        emit_str_grow(&mut g);
        let bytes = &g.e.b[start as usize..];
        assert!(has(bytes, &[0x4D, 0x29, 0xFA]), "rt_str_grow 缺 sub r10, r15");
        assert!(g.labels.contains_key("sg_oom"), "rt_str_grow 缺 sg_oom");
        assert!(g.ldd("sg_oom") < g.ldd("sg_fit"), "sg_oom 须在 sg_fit 前");

        let mut c = Em::new();
        emit_cell_new(&mut c);
        assert!(c.labels.contains_key("cn_oom"), "rt_cell_new 缺 cn_oom");
        assert!(c.ldd("cn_oom") < c.ldd("cn_ok"), "cn_oom 须在 cn_ok 前");

        let mut k = Em::new();
        emit_closure_new(&mut k);
        assert!(k.labels.contains_key("co_oom"), "rt_closure_new 缺 co_oom");
        assert!(k.ldd("co_oom") < k.ldd("co_ok"), "co_oom 须在 co_ok 前");
    }
}
