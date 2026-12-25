# 自举/reseed —— 换种编排（入仓最小集）

> 2026-12-14 自 `build/reseed/`（gitignored 本机脚本库）入仓：新 clone/换机仍可复现
> 换种三轮，而不只有 `构建.sh 自检` 的四幕可复现构建。

| 文件 | 作用 |
|---|---|
| `round.sh` | 单轮：以链目录四 ELF 编译 `自举/` 四源，产新四段（每幕 timeout＋非空断言＋单文件 ulimit 保险丝） |
| `run_reseed.sh` | 三轮收敛：c0（仓库种子）→ r1 → r2 → r3；`c2==c3` 逐段 sha256 判 FIXPOINT；任一轮失败或未收敛＝非零退出 |

## 用法（WSL / Linux）

```sh
sh 自举/reseed/run_reseed.sh            # 工作目录缺省 /tmp/tansnow-reseed
sh 自举/reseed/run_reseed.sh /tmp/my-reseed
```

- 仓库根默认取脚本上两级；异位检出用 `TANSNOW_REPO` 改指。工作目录用参数或
  `TANSNOW_RESEED_DIR` 改，须在本地 fs（勿放 `/mnt`，9p 缓存有假象——档案 §九.6）。
- 前置：Linux x86-64（WSL 发行版 `tansnow`）＋ POSIX `sh` ＋ busybox 子集；
  自举链须 ≥4GB 内存（`round.sh` 内设自举档帽 3.0GiB／栈 1GiB／帧 65536，D278/D385）。
- 退出码：`0` 仅当三轮全过且 `c2==c3`；任一段编译失败、字节为空或未收敛＝非零。
- 收敛后**装种子是独立人工动作**（按台账/运维手册回写 `自举/elf/`、
  `构建.sh` 四钉与 `零依赖声明.md`）；`run_reseed.sh` 只读仓库、只写工作目录。
- `build/reseed/` 其余本机排障脚本不入仓；最小可复现集即本目录两脚本。
