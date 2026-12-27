#!/bin/sh
# 换种单轮（D121 形态重建；D170 修正版——护栏＋字节断言＋chmod 补齐）：
# round.sh <链目录> <输出目录> <源目录>
# 以链目录四 ELF 为工具链，顺序编译四源，产出输出目录四 ELF（原名＝
# 轮 N 产物即轮 N+1 的链——§九.11 链传递房规；产物带「新」前缀的写法
# 曾致三轮收敛空转，D170 实证）。每段独立子目录编译（--映像 固定名部件
# 映像件1/映像件2 落 CWD，防串台）。工作物一律 WSL /tmp。
# 每幕带 timeout 护栏（事故铁律）与字节数非空断言（空比空假绿房规）；
# 轮间哈希逐段比对，轮 N==轮 N-1 即收敛（cgen 源变更批轮 2 四段全变
# 是真收敛的正常形态——「纹丝不动」反而是空转的症状）。
# 2026-12-14 自 build/reseed/ 入仓（审查清欠：换机/clone 可再生）；三参
# 相对路径先固化为绝对——脚本随会 cd 入各段工作目录。
set -e
[ "$#" -ge 3 ] || { echo "用法：sh round.sh <链目录> <输出目录> <源目录>" >&2; exit 2; }
# D260-2 保险丝：单文件 ≤64MiB（131072×512B）——失控写不再吃盘。上限同时是合法产物
# 的硬顶：cgen.elf 增长逼近时换种会在写盘处被斩断（2026-12-26 审阅修复批：旧值 20MB
# 时 cgen 已 17.4MB、余量不足 3MB，注释仍写「~14.2MB」）。余量由
# regressions::reseed_fuse_headroom 守（≥ cgen 种子 2 倍）——逼近即红，同批抬上限。
ulimit -f 131072
# D278 帽分档：自举档 3.0GiB（与 hostbuild_stage0.sh HEAP／构建.sh 自检 同值）——
# c0 由宿主以 3.0 建，链上 cgen 须读同一值方得 c1==c0；用户档 1.85 缺省不动。
TANSNOW_HEAP=3221225472; export TANSNOW_HEAP
# D385：工具链档位（与 构建.sh 同值）——运行时自管栈，不读 ulimit。
TANSNOW_STACK=1073741824; export TANSNOW_STACK
TANSNOW_DEPTH=65536; export TANSNOW_DEPTH
CHAIN="$1"
OUT="$2"
SRC="$3"
case "$CHAIN" in /*) ;; *) CHAIN="$(pwd)/$CHAIN" ;; esac
case "$OUT" in /*) ;; *) OUT="$(pwd)/$OUT" ;; esac
case "$SRC" in /*) ;; *) SRC="$(pwd)/$SRC" ;; esac
[ -d "$CHAIN" ] || { echo "链目录不存在：$CHAIN" >&2; exit 2; }
[ -d "$SRC" ] || { echo "源目录不存在：$SRC" >&2; exit 2; }
mkdir -p "$OUT"
for seg in 词法器 解析器 编译器 cgen; do
  W="$OUT/$seg"
  mkdir -p "$W"
  cd "$W"
  cp "$CHAIN"/*.elf .
  chmod +x *.elf
  cp "$SRC"/*.tsnow .
  timeout 60 ./词法器.elf "$seg.tsnow" . > tok.txt || { echo "FAIL lex $seg"; exit 1; }
  timeout 120 ./解析器.elf tok.txt > ast.txt || { echo "FAIL parse $seg"; exit 1; }
  timeout 600 ./编译器.elf ast.txt > dump.txt || { echo "FAIL comp $seg"; exit 1; }
  timeout 1800 ./cgen.elf --映像 dump.txt "$seg.elf" || { echo "FAIL cgen $seg"; exit 1; }
  # D253：写面已改九件式（体拆 8 件＋头）——旧两件式 cat 会产出截断坏种子（8 倍偏小）
  cat 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 > "$seg.elf"
  rm -f 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 tok.txt ast.txt dump.txt
  B=$(wc -c < "$seg.elf")
  [ "$B" -gt 0 ] || { echo "EMPTY $seg"; exit 1; }
  echo "$seg $B"
done
for seg in 词法器 解析器 编译器 cgen; do
  mv "$OUT/$seg/$seg.elf" "$OUT/$seg.elf"
done
sha256sum "$OUT"/词法器.elf "$OUT"/解析器.elf "$OUT"/编译器.elf "$OUT"/cgen.elf
echo "round done: $OUT"
