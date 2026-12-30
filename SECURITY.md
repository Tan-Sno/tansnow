# 安全策略

## 支持的版本

| 版本 | 安全更新 |
|---|---|
| 2.116.x | 支持 |
| < 2.116 | 不再维护 |

## 报告漏洞

如发现安全问题（例如编译器或运行时越界、LSP／CLI 注入、构建链与种子完整性问题），
请**不要**在公开 Issue 中披露细节，而应通过 GitHub 仓库的
[私密漏洞报告](https://github.com/Tan-Sno/tansnow/security/advisories/new)
（Security → Report a vulnerability）提交。

报告中请尽量包含：受影响的版本或提交、最小复现程序或输入、平台与执行路径
（Linux x86-64／WSL2／AArch64）、期望行为与实际行为，以及必要的诊断输出。
维护者确认后会与报告人协调修复与披露时间。

## 披露

修复随新版本发布后，维护者通过 GitHub Security Advisory 公开披露并致谢，
同时在 [`CHANGELOG.md`](CHANGELOG.md) 记录安全相关修复。公开披露前请保持报告内容保密。

## 范围

- 编译器、运行时与标准库的崩溃、越界、无限循环或不可接住的错误逃逸；
- CLI／LSP／格式化／lint 工具的文件写入、路径与进程边界问题；
- 仓库构建链与自举种子完整性。

一般缺陷、文档错误与功能建议请通过公开 Issue 反馈（见 [`CONTRIBUTING.md`](CONTRIBUTING.md)）。
