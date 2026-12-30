# 参与贡献

感谢你对昙雪（TanSnow）的关注！欢迎通过问题反馈、文档改进与代码贡献参与本项目。

## 行为准则

参与本项目的所有互动均须遵守 [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)。

## 报告问题与建议

- 提交前请先搜索已有 Issue，避免重复。
- 缺陷报告与功能建议请使用仓库提供的议题模板，说明背景、期望行为与实际行为。
- 缺陷报告请尽量附上最小可复现的 `.tsnow` 程序与命令、`VERSION`（或提交哈希）、平台与执行路径
  （自举链／VM／树／原生）、完整诊断输出与退出码。
- **安全漏洞请勿公开提交 Issue**，请按 [`SECURITY.md`](SECURITY.md) 通过 GitHub 私密漏洞报告提交。

## 开发环境

日常使用只需要 Linux（或 Windows 的 WSL2）与 POSIX `sh`，无需 Rust；参与开发需要 Rust 工具链
（stable 即可，依赖版本由 `Cargo.lock` 固定）与 `git`。

- 自举链自检（四段 fixpoint 重建，约 4 GB 内存）：

  ```sh
  sh 自举/构建.sh 自检
  ```

- Rust 参考宿主与测试：

  ```sh
  cargo build --release
  cargo test --lib -- --test-threads=1
  export TANSNOW_LIB="$PWD"
  cargo test --test tiku -- --test-threads=1
  cargo test --test regressions -- --test-threads=1
  ```

  `phase5_bootstrap` 等自举对拍套件要求**未设置** `TANSNOW_LIB`，其余套件以 `TANSNOW_LIB` 指向仓库根。
  完整验证入口为 `sh 自举/验证.sh`（默认为全部十套测试；真机与 AArch64 相关用例需要 WSL2 与
  `qemu-aarch64`，缺失时默认跳过，设置 `TANSNOW_REQUIRE_REAL=1` 可令其失败即报错）。

- 涉及自举链的改动（`自举/` 下的 `.tsnow` 源码、种子 ELF，以及 `自举/cgen.tsnow` 中的镜像代码）：
  必须同步相应镜像并重建四段种子（流程见 `自举/reseed/README.md` 与 `docs/换种批规划.md`），
  并在 Pull Request 中注明已验证 `sh 自举/构建.sh 自检` 与 `sh 自举/验证.sh 换种`（常规换种快闸，
  约 6 分钟，覆盖 A64 自交叉与自编译峰值预算）。 `sh 自举/验证.sh 发布` 与 `sh 自举/验证.sh 换种全`
  属于维护者的版本发布／批次收尾重闸（含全部套件与 qemu A64 三段自举），不要求每个 Pull Request 运行。

## 语言与文档规范

- 语义与边界以 `手册.md`、`梦码题集.md`、`设计决策.md` 为准。修改语言行为时请同步测试、手册与题集；
  引入或调整语义裁决时同步更新 `设计决策.md`。
- 面向用户的文档使用规范、克制的简体中文，术语保持一致（如「自举链」「参考宿主」「种子」「换种」「标准库」）；
  面向用户的文档不应引用未随仓库提供的内部资料。
- 修改对外文档时请同步检查 `README.md`、`CONTRIBUTING.md`、`SECURITY.md`、`CHANGELOG.md` 与 `docs/`
  中的版本号、链接和命令是否一致；版本只写入 `VERSION`／`CHANGELOG.md`／`docs/版本史.md`，
  其它文档用指针引用，避免多处复制易腐数字。
- 版本记录只在 `docs/版本史.md` 追加，其它文档不复制完整版本链。
- 新增或变更标准库公开成员时，须提供英文别名，并同步 `docs/库双语名表.md` 与相关测试。
- 源码与文档统一使用 UTF-8 编码与 LF 换行；`.tsnow` 源使用 2 空格缩进，Rust 使用 4 空格缩进
  （见 `.editorconfig`）。
- 请勿提交构建生成物；`*.elf`、`*.build` 等由 `.gitignore` 忽略（仓内自举种子除外）。

## 提交与拉取请求

- 提交说明使用简洁明确的中文（或中英双语），首行概括改动，建议采用 `<范围>: <摘要>` 形式。
- Pull Request 请填写模板中的变更摘要、相关问题与验证方式；涉及 CLI、诊断文案或行为变化时请附前后对比。
- 一次 Pull Request 聚焦一件事；纯文档改动与语义改动请尽量分开提交。

## 许可

本项目以 **MIT OR Apache-2.0** 双许可发布（见 `LICENSE-APACHE`、`LICENSE-MIT`、`COPYRIGHT`）。
提交贡献即表示你同意以同一许可发布你的贡献。
