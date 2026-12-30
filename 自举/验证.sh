#!/bin/sh
# 2026-12-14 审查清欠：单一验证入口（把两轮环境语义编码进脚本，不再靠手工记命令）。
# 用法：sh 自举/验证.sh [套件...]     # 缺省：全套十套件
#   套件：lib tiku regressions phase4_native phase4_a64 phase4_real phase4_spike
#         phase5_bootstrap phase5_retire fuzz
#   sh 自举/验证.sh 发布               # 发布闸＝十套件（调试构建）＋醒锚清单「发布前」闸
#   sh 自举/验证.sh 换种               # 换种快闸＝醒锚清单「换种后」闸（retire_a64_selfcross＋d266_peak_budget，约 5–10 分钟）；
#                                      #   常规换种批用这一档；不跑 qemu 三段自举
#   sh 自举/验证.sh 换种全             # 收尾重闸＝醒锚清单「收尾」闸（d261_a64_three_stage qemu 三段自举，约 2h55）；
#                                      #   版本发布/批次完结收尾时跑一次
# 两轮内存环境（档案 §二）：
#   phase5_bootstrap（自举对拍）须 TANSNOW_LIB 缺席；其余各套须 TANSNOW_LIB＝仓根。
# 真机闸：发布前设 TANSNOW_REQUIRE_REAL=1——WSL 发行版 / qemu-aarch64-static 缺席即红；
#   默认未设或 0＝保留开发态「缺席打印跳过、不算红」语义。发布／换种／换种全三模式强制置 1。
# 醒锚闸（2026-12-17）：tests/ignore_manifest.txt 第 3 列「唤醒触发器」即选择器。
#   取经 NUnit Explicit——闸只因被正向选中而运行，不因「跑全套」而顺带运行；
#   取经 LLVM lit——「记在账上」不等于「跑过」：清单在册而未报 ok、归属不唯一、
#   该触发器下一个闸都没选中，一律红（同 lit 的 UNRESOLVED 与筛选后零运行）。
#   闸一律 release 构建、--ignored --exact 逐名串行（--test-threads=1：重闸不得并跑）。
#   TANSNOW_GATE_LIST=1：只列出所选闸（每行「套件 测试名」）后退出，不编译、不运行。
# 变量：CARGO 可指定 cargo 路径（缺省 cargo）；TANSNOW_REPO 改指仓库根（缺省脚本上两级）。
# 路径：子进程导出 TANSNOW_LIB 用宿主可读形（LIB_ROOT：MSYS cygpath -m／WSL 调 Windows cargo 用 wslpath -m）。
# 环境：WSL 调 Windows cargo 时 Linux 环境变量缺省不跨界（只认 WSLENV 清单）——本脚本把
#   自己导出的 TANSNOW_LIB／TANSNOW_REQUIRE_REAL 以 /w 旗标（仅 WSL→Windows 方向）并入 WSLENV
#   （见下方桥接块）；调用方自带的 RUSTFLAGS 等须经 WSLENV 自行桥接（同样宜带 /w）。
REPO="${TANSNOW_REPO:-$(CDPATH= cd "$(dirname "$0")/.." && pwd)}"
case "$REPO" in
  /*) ;;
  *) REPO=$(CDPATH= cd "$REPO" && pwd) ;;
esac
CARGO_BIN="${CARGO:-cargo}"
# 库搜索路径导出形（LIB_ROOT）：测试子进程是宿主原生可执行时须用宿主可读路径——
# MSYS/Git Bash 用 cygpath -m（转为盘符正斜线形）；WSL 调 Windows cargo 用 wslpath -m
# （转为盘符正斜线形）；原生 Linux cargo 保持 POSIX 形。避免 TANSNOW_LIB 路径形态
# 误伤只看继承环境的夹具（2026-12-18 发布闸三例结案）。
LIB_ROOT="$REPO"
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*)
    if command -v cygpath >/dev/null 2>&1; then
      _p=$(cygpath -m "$REPO" 2>/dev/null || true)
      [ -n "$_p" ] && LIB_ROOT="$_p"
    fi
    ;;
  Linux)
    _cargo_real=$(command -v "$CARGO_BIN" 2>/dev/null || true)
    case "$_cargo_real" in
      /mnt/*|*.exe)
        if command -v wslpath >/dev/null 2>&1; then
          _p=$(wslpath -m "$REPO" 2>/dev/null || true)
          [ -n "$_p" ] && LIB_ROOT="$_p"
        fi
        ;;
    esac
    ;;
esac
# WSLENV 桥接（2026-12-27 数值语义精确化换种批实证）：WSL 调 Windows cargo（interop）时 Linux
# 环境变量缺省**不跨界**——只认 WSLENV 清单（D329 教训；build/reseed/hostbuild_stage0.sh 同治）。
# 本脚本按套件导出的 TANSNOW_LIB／TANSNOW_REQUIRE_REAL 若不入清单，Windows 侧 cargo 与测试进程
# 看不到：前者致依赖声明环的夹具报「找不到库」，后者使真机闸退回「缺席即跳过」——假绿面。
# 值已是宿主可读形（LIB_ROOT 经 wslpath -m），按名桥接不做路径转换；调用方其余条目原样保留，
# 二者同名旧条目（无论旗标）让位于 /w 形。**必须带 /w 旗标（仅 WSL→Windows 方向）**：WSLENV 是双向的，
# 无旗标时 Windows 侧测试进程再起 wsl.exe 进发行版跑构建配方，Windows 形的值会倒灌回发行版——
# 种子词法器按「:」拆声明环，报「库搜索路径必须是绝对路径（TANSNOW_LIB）：E」（首版实证：
# phase5_retire 9 红、发布前 retire 三闸与换种闸全红）。围栏：regressions::verify_runner_and_real_gate
# （文本）＋phase5_retire::verify_runner_env_crosses_wsl_interop（行为，桩 cargo 真跑本入口：正向可见、反向不倒灌）。
case "${_cargo_real:-}" in
  /mnt/*|*.exe)
    for _v in TANSNOW_LIB TANSNOW_REQUIRE_REAL; do
      _keep=""
      for _e in $(printf '%s' "${WSLENV:-}" | tr ':' ' '); do
        [ -n "$_e" ] || continue
        [ "${_e%%/*}" = "$_v" ] && continue   # 同名旧条目（无论旗标）让位于 /w 形
        _keep="${_keep:+$_keep:}$_e"
      done
      WSLENV="${_keep:+$_keep:}$_v/w"
    done
    export WSLENV ;;
esac
ALL="lib tiku regressions phase4_native phase4_a64 phase4_real phase4_spike phase5_bootstrap phase5_retire fuzz"
GATE=""
case "${1:-}" in
  发布|换种) GATE="$1"; shift ;;
  换种全) GATE=换种全; shift ;;
esac
SUITES=""
if [ -n "$GATE" ]; then
  [ "$#" -eq 0 ] || { echo "「$GATE」不接套件参数" >&2; exit 2; }
  # 两模式即真机闸：WSL 发行版／qemu 缺席由各测试的探测点报红，不得缺席即绿
  TANSNOW_REQUIRE_REAL=1
  export TANSNOW_REQUIRE_REAL
fi
if [ "$GATE" = 发布 ]; then
  [ "${TANSNOW_GATE_LIST:-0}" = 1 ] || SUITES="$ALL"
elif [ -z "$GATE" ]; then
  if [ "$#" -gt 0 ]; then SUITES="$*"; else SUITES="$ALL"; fi
fi
for s in $SUITES; do
  case " $ALL " in
    *" $s "*) ;;
    *) echo "未知套件：$s（可用：$ALL）" >&2; exit 2 ;;
  esac
done
LIST_ONLY=0
if [ -n "$GATE" ] && [ "${TANSNOW_GATE_LIST:-0}" = 1 ]; then LIST_ONLY=1; fi
if [ "$LIST_ONLY" = 1 ]; then
  # 只列单时标准输出即数据面（每行「套件 测试名」）——横幅走标准错误
  echo "验证入口：仓库 $REPO；TANSNOW_REQUIRE_REAL=1；只列单：$GATE" >&2
else
  echo "验证入口：仓库 $REPO；TANSNOW_REQUIRE_REAL=${TANSNOW_REQUIRE_REAL:-0}；套件：${SUITES:-无}；醒锚闸：${GATE:-无}"
fi
cd "$REPO" || { echo "无法进入仓库根：$REPO（检查 TANSNOW_REPO／脚本位置）" >&2; exit 2; }

gate_list() {  # $1=触发器 → 标准输出每行「套件 测试名」；归属不唯一或无归属即红
  # 清单以全角竖线分列；先换成 ASCII 竖线再按列取（awk 不依赖多字节分隔符）
  names=$(sed 's/｜/|/g' "$REPO/tests/ignore_manifest.txt" \
    | awk -F'|' -v t="$1" 'substr($1, 1, 1) != "#" && index($3, t) { print $1 }')
  [ -n "$names" ] || return 0
  for n in $names; do
    owner=$(grep -l -E "^[[:space:]]*fn $n\\(" "$REPO"/tests/*.rs 2>/dev/null | sed 's#.*/##; s#\.rs$##')
    case "$owner" in
      *"
"*)
        echo "醒锚清单：$n 的归属套件须唯一（实得：$(printf '%s ' $owner)）" >&2
        return 1 ;;
      '')
        echo "醒锚清单：$n 在 tests/*.rs 无归属（已改名或已删——清单须同批回对）" >&2
        return 1 ;;
    esac
    echo "$owner $n"
  done
}

run_gates() {  # $1=触发器 → 逐套件串行执行；任一闸未报 ok 即红
  out=$(gate_list "$1") || { echo "醒锚闸清单解析失败（触发器：$1）" >&2; return 1; }
  [ -n "$out" ] || { echo "醒锚闸清单为空（触发器「$1」）——不得空跑即绿" >&2; return 1; }
  printf '%s\n' "$out" > "$WORK/gates.txt"
  for s in $(awk '{ print $1 }' "$WORK/gates.txt" | sort -u); do
    names=$(awk -v s="$s" '$1 == s { print $2 }' "$WORK/gates.txt")
    LOG="$WORK/gate.$s.log"
    echo "== 醒锚闸「$1」：$s（$(printf '%s\n' "$names" | grep -c .) 项；release／--ignored／--exact／串行）=="
    if [ "$s" = phase5_bootstrap ]; then
      ( unset TANSNOW_LIB; "$CARGO_BIN" test --release --test "$s" -- --ignored --exact --test-threads=1 $names ) > "$LOG" 2>&1
    else
      ( TANSNOW_LIB="$LIB_ROOT"; export TANSNOW_LIB; "$CARGO_BIN" test --release --test "$s" -- --ignored --exact --test-threads=1 $names ) > "$LOG" 2>&1
    fi
    rc=$?
    grep -E '^(running |test |test result)' "$LOG"
    red() {
      mkdir -p build
      cp "$LOG" "build/verify-gate-$s.log"
      echo "$1——日志留存 build/verify-gate-$s.log" >&2
    }
    if [ "$rc" -ne 0 ]; then
      red "醒锚闸套件报红：$s（退出码 $rc）"
      return 1
    fi
    for n in $names; do
      grep -q -F -x "test $n ... ok" "$LOG" && continue
      red "醒锚闸未执行到位：$n（清单在册但未报 ok——不得记为已跑）"
      return 1
    done
  done
}

if [ -n "$GATE" ]; then
  trig=发布前
  [ "$GATE" = 换种 ] && trig=换种后
  [ "$GATE" = 换种全 ] && trig=收尾
  if [ "${TANSNOW_GATE_LIST:-0}" = 1 ]; then
    # 只列单：不编译、不运行——清单解析本身即可被机器核对
    out=$(gate_list "$trig") || { echo "醒锚闸清单解析失败（触发器：$trig）" >&2; exit 1; }
    [ -n "$out" ] || { echo "醒锚闸清单为空（触发器「$trig」）——不得空跑即绿" >&2; exit 1; }
    printf '%s\n' "$out"
    exit 0
  fi
fi

if ! command -v "$CARGO_BIN" >/dev/null 2>&1; then
  echo "找不到 cargo：$CARGO_BIN（可用 CARGO 环境变量指定）" >&2
  exit 2
fi
fail=0
for s in $SUITES; do
  if [ "$s" = phase5_bootstrap ]; then
    echo "== $s（TANSNOW_LIB 缺席）=="
    if ( unset TANSNOW_LIB; "$CARGO_BIN" test --test phase5_bootstrap ); then :; else fail=1; fi
  elif [ "$s" = lib ]; then
    echo "== lib（TANSNOW_LIB=$LIB_ROOT）=="
    if ( TANSNOW_LIB="$LIB_ROOT"; export TANSNOW_LIB; "$CARGO_BIN" test --lib ); then :; else fail=1; fi
  else
    echo "== $s（TANSNOW_LIB=$LIB_ROOT）=="
    if ( TANSNOW_LIB="$LIB_ROOT"; export TANSNOW_LIB; "$CARGO_BIN" test --test "$s" ); then :; else fail=1; fi
  fi
done
if [ -n "$GATE" ]; then
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/tansnowgate.XXXXXX") || { echo "无法建闸日志暂存目录" >&2; exit 2; }
  trap 'rm -rf "$WORK"' EXIT
  if ! run_gates "$trig"; then fail=1; fi
fi
if [ "$fail" -ne 0 ]; then
  echo "验证失败：至少一套红——不得交付" >&2
  exit 1
fi
if [ -n "$GATE" ]; then
  echo "验证通过：${SUITES:+$SUITES ＋ }醒锚闸「$trig」"
else
  echo "验证通过：$SUITES"
fi
