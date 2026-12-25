#!/bin/sh
# 换种三轮（c0→r1→r2→r3）：轮 1 链＝仓库四段种子，轮 2 链＝轮 1，轮 3 链＝轮 2；
# c2==c3 逐段 sha256 即收敛（FIXPOINT）；任一轮失败或未收敛＝非零退出，
# 不得入库（D170/D385 同律）。
# 用法：sh 自举/reseed/run_reseed.sh [工作目录]
#   工作目录缺省 ${TANSNOW_RESEED_DIR:-/tmp/tansnow-reseed}；须在 Linux 本地 fs
#   （WSL /tmp；/mnt 直跑有 9p 缓存假象，档案 §九.6）。
#   仓库根：脚本上两级（自举/reseed → 仓根），可用 TANSNOW_REPO 改指。
# 前置：Linux x86-64（WSL 发行版 tansnow）＋ POSIX sh ＋ busybox 子集；
#   自举链须 ≥4GB 内存（D278 自举档堆帽 3.0GiB，round.sh 内设）。
# 预期：c0==c1==c2（当前四段种子是 fixpoint）→ 三轮同哈希；
#   若刚换了种子/Linux 侧重新铸链，则收敛以 c2==c3 为准。
set -e
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
REPO="${TANSNOW_REPO:-$(CDPATH= cd "$HERE/../.." && pwd)}"
case "$REPO" in /*) ;; *) REPO=$(CDPATH= cd "$REPO" && pwd) ;; esac
W="${1:-${TANSNOW_RESEED_DIR:-/tmp/tansnow-reseed}}"
case "$W" in /*) ;; *) W="$(pwd)/$W" ;; esac
ROUND="$HERE/round.sh"
[ -f "$ROUND" ] || { echo "缺 round.sh：$ROUND" >&2; exit 2; }
[ -d "$REPO/自举/elf" ] || { echo "缺种子目录：$REPO/自举/elf" >&2; exit 2; }
mkdir -p "$W"

collect() {   # round.sh 把产物写在 $OUT/$seg.elf（顶层）——按段名取同名件
  src="$1"
  dst="$2"
  mkdir -p "$dst"
  for s in 词法器 解析器 编译器 cgen; do
    cp "$src/$s.elf" "$dst/$s.elf" || { echo "collect FAIL $s"; exit 1; }
  done
}

if [ -f "$W/r1/cgen.elf" ] && [ -f "$W/r1/词法器.elf" ]; then
  echo "=== 轮 1 已有产物，复用 ==="
else
  echo "=== 轮 1（链＝仓库现种子）==="
  rm -rf "$W/r1"
  sh "$ROUND" "$REPO/自举/elf" "$W/r1" "$REPO/自举" || { echo "R1 FAIL"; exit 1; }
fi
collect "$W/r1" "$W/c1"

echo "=== 轮 2 ==="
rm -rf "$W/r2" "$W/c2"
sh "$ROUND" "$W/c1" "$W/r2" "$REPO/自举" || { echo "R2 FAIL"; exit 1; }
collect "$W/r2" "$W/c2"

echo "=== 轮 3 ==="
rm -rf "$W/r3" "$W/c3"
sh "$ROUND" "$W/c2" "$W/r3" "$REPO/自举" || { echo "R3 FAIL"; exit 1; }
collect "$W/r3" "$W/c3"

echo "=== 收敛判定（c2 vs c3 逐段哈希）==="
ok=1
for s in 词法器 解析器 编译器 cgen; do
  a=$(sha256sum "$W/c2/$s.elf" | cut -d' ' -f1)
  b=$(sha256sum "$W/c3/$s.elf" | cut -d' ' -f1)
  if [ "$a" = "$b" ]; then echo "$s 收敛 OK"; else echo "$s 未收敛：$a vs $b"; ok=0; fi
done
# 未收敛即非零出口：下游（装种子、回写哈希）靠退出码判停。
if [ "$ok" != 1 ]; then
  echo "RESEED FAILED：未收敛——不得入库" >&2
  exit 1
fi

echo "=== c3 四段尺寸与哈希 ==="
for s in 词法器 解析器 编译器 cgen; do
  printf "%s %s %s\n" "$s" "$(wc -c < "$W/c3/$s.elf")" "$(sha256sum "$W/c3/$s.elf" | cut -d' ' -f1)"
done
echo "=== 合计 ==="
cat "$W/c3/词法器.elf" "$W/c3/解析器.elf" "$W/c3/编译器.elf" "$W/c3/cgen.elf" | wc -c
echo "=== 仓库现种子对照 ==="
for s in 词法器 解析器 编译器 cgen; do
  printf "%s %s %s\n" "$s" "$(wc -c < "$REPO/自举/elf/$s.elf")" "$(sha256sum "$REPO/自举/elf/$s.elf" | cut -d' ' -f1)"
done
cat "$REPO/自举/elf/词法器.elf" "$REPO/自举/elf/解析器.elf" "$REPO/自举/elf/编译器.elf" "$REPO/自举/elf/cgen.elf" | wc -c
echo "RESEED CONVERGED"
