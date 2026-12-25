## 变更摘要

<!-- 说明做了什么、为什么这样做。 -->

## 相关问题

<!-- 关联的 Issue，例如：Closes #123 -->

## 验证方式

<!-- 列出实际执行过的命令与结果；如涉及自举链，请注明是否已重建种子并自检。 -->

- [ ] `cargo test --lib -- --test-threads=1`
- [ ] `TANSNOW_LIB="$PWD" cargo test --test tiku -- --test-threads=1`
- [ ] `TANSNOW_LIB="$PWD" cargo test --test regressions -- --test-threads=1`
- [ ] `sh 自举/构建.sh 自检`（如涉及自举链）

## 检查清单

- [ ] 语义或行为变化已同步 `手册.md`、`梦码题集.md` 或 `设计决策.md`（如适用）
- [ ] 涉及标准库公开成员时，已同步英文别名与 `docs/库双语名表.md`
- [ ] 新增或修改的文档符合仓库用语规范，未引用未随仓库提供的内部资料
- [ ] 未提交构建生成物
- [ ] 同意以 `MIT OR Apache-2.0` 双许可发布本贡献
