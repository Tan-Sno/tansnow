//! 「昙雪」归档宿主库（S5-8 起退出构建路径——**不在构建路径上**；归档≠冻结，工具面持续演进；语言工具链＝
//! `自举/构建.sh` 四段 ELF）。
//!
//! **库调用契约（D073/D095——深递归护栏的真实可达性）**：词法/解析/求值的
//! 深嵌套护栏（表达式 512／语句 256／尝试 1024）按 512MB 大栈标定（D208 自 256MB 增重）；CLI 面由
//! `interp::with_big_stack` 全程包裹，测试辅助（regressions run_tree/run_vm）
//! 同构。**库内直调**（绕过 main 自行调 `lexer`/`parser`/`Interp::run`）若喂
//! 护栏值附近的深嵌套源，默认线程栈可能先于护栏溢出（Rust abort，非干净诊断）
//! ——库消费者应将入口包进 `interp::with_big_stack`（与 main 同构），或在已知
//! 浅嵌套域使用。此为 D073 残余体验债的成文处置：护栏值本身三端可达性不变。

pub mod ast;
pub mod builtins;
pub mod bytecode;
pub mod contracts;
pub mod diag;
pub mod doc;
pub mod errcode;
pub mod interp;
pub mod lexer;
pub mod lint;
pub mod lintcfg;
pub mod lsp;
pub mod lexer_xid;
pub mod native;
pub mod ops;
pub mod parser;
pub mod sha256;
pub mod token;
pub mod value;
pub mod vm;
pub mod width;
