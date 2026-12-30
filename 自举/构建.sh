#!/bin/sh
# 「昙雪」工具链构建配方（S5-8 宿主退役版；D197 交付面）
#
# 工具链＝四段静态 ELF（自举/elf/）：syscall 直连，无 libc、无动态链接器、
# 无外部运行时、无网络。本配方之外的全部依赖面：
#   Linux x86-64 内核 ＋ POSIX sh ＋ busybox 子集
#   （cat/cmp/cp/chmod/dirname/grep/head/mkdir/mv/mktemp/od/rm/sha256sum/tail/timeout/uname/wc）＋ ≥2GB 内存（一般程序）
#   （cgen 产物帽分档——D278：用户档 1.85GiB 缺省不变、自举档 3.0GiB 经 TANSNOW_HEAP；
#    D252 提帽；D257-3 提 3.5 在 2GB 时代否决，4GB WSL 下前提已变）。Rust 宿主已退役归档，不在构建路径上。
#   **自举链（自检／换种）须 ≥4GB**（自举档堆帽 3.0GiB；2GB 下仅 27MB 头寸，SIGBUS 历史见运维手册）。
#
# 用法（仓库根默认取本脚本位置的上一级——与检出位置无关；可用环境变量 TANSNOW_REPO 改指）：
#   sh 构建.sh 自检                      # 四段全链重建与种子逐字节对拍
#                                       # （fixpoint；本机 4GB WSL 实测约 20 秒）
#   sh 构建.sh 程序 <源.tsnow> [参数...]    # 全链编译任意「昙雪」程序并真跑（秒级）
#                                       # 程序需读写数据文件：TANSNOW_RUNDIR=<目录> 指运行上下文
#   sh 构建.sh 编译 <源.tsnow> [输出.elf]   # 只编译、不运行；默认落 <源目录>/<名>.elf，
#                                       # 并写 <输出>.elf.build 可复现凭据（无时间戳）
#   sh 构建.sh 交叉 <源.tsnow> [输出.elf]  # 产 aarch64 ELF（A64 选择器；默认
#                                       # <源目录>/<名>.a64.elf；不自动跑——
#                                       # 运行需外部 qemu-aarch64，非工具链依赖）
#   sh 构建.sh 校验 <源.tsnow>            # 词法→解析→编译三段即停，不产码、不留产物
#   sh 构建.sh 凭据 <产物.elf> [源.tsnow]  # 全量核验 .build 凭据（产物／四段种子／
#                                       # 工具版本／堆帽／目标／源哈希；源可定位才核）
#   sh 构建.sh 医生                       # 安装/环境自检（内核、架构、命令、四段种子）
#
# 环境变量：
#   TANSNOW_REPO    仓库根（异位检出时改指）
#   TANSNOW_RUNDIR  程序运行上下文目录（程序读写数据文件的落点）
#   TANSNOW_LIB     库搜索路径（D199）——用户项在前，工具链根自动追加在后；
#                   显式项须绝对路径，空项/相对项由词法器显式 die。
#                   未设/空＝仅工具链根（标准库 库/ 在其下，随仓/随安装树可用）。
#
# 栈与帧数档位（D385）：运行时自管栈——启动时 mmap 自用栈，预算与帧数上限经
#   TANSNOW_STACK／TANSNOW_DEPTH 给（缺省 4 MiB／2000 帧）。本配方只给四段种子设
#   工具链档（1 GiB／65536）；用户产物在 程序 模式按调用者的原档位跑。
#
# 纪律：工作物一律入本地 fs 暂存目录再跑（/mnt 直跑有 9p 缓存海森假象——档案 §九.6）。
# 纪律：`程序` 模式是**测试形态**（临时目录＋timeout 30）——要交付产物请用 `编译`。

set -e

REPO="${TANSNOW_REPO:-$(CDPATH= cd "$(dirname "$0")/.." && pwd)}"
# TANSNOW_REPO 允许相对调用者 cwd 给出；脚本随后会 cd，先固化为绝对路径
case "$REPO" in
  /*) ;;
  *) REPO="$(CDPATH= cd "$REPO" && pwd)" ;;
esac
ELF="$REPO/自举/elf"
SRC="$REPO/自举"
MODE="${1:-自检}"
ORIG_PWD=$(pwd)   # 源文件/运行目录基准（脚本随后 cd 入暂存目录）
# TANSNOW_RUNDIR 也允许相对调用者 cwd；在切目录前固化，避免落进临时目录后被 trap 删除
if [ -n "${TANSNOW_RUNDIR:-}" ]; then
  case "$TANSNOW_RUNDIR" in
    /*) ;;
    *) TANSNOW_RUNDIR="$ORIG_PWD/$TANSNOW_RUNDIR" ;;
  esac
fi

# D199：库搜索路径——工具链根作为最后一环（用户项在前；标准库 库/ 在其下）。
# 未设/空＝仅工具链根；显式项追加在其前。空项/相对项由词法器显式 die。
TANSNOW_LIB_DECL="${TANSNOW_LIB-}"   # 构建时声明值（记入凭据；不含自动追加的仓根）
TANSNOW_LIB="${TANSNOW_LIB:+$TANSNOW_LIB:}$REPO"
export TANSNOW_LIB

# D385：工具链档位——栈与帧数。运行时自管栈：四段种子各自在启动时 mmap 一块自用栈，
# 预算（TANSNOW_STACK，字节）与帧数上限（TANSNOW_DEPTH）是运行时自己的显式档位——
# 不读、也不依赖调用方的 ulimit（手调种子、换入口、换机器都同义）。与 D278 的
# TANSNOW_HEAP 同律：只作用于四段种子；程序模式真跑用户产物前撤回调用者的原值，
# 用户程序保持缺省档（4 MiB／2000 帧）。取值依据：语言级深度护栏的边界源
# （D074 512／D095 256／D112 8192）须在自举链上全数编过、且先于内部护栏给出
# 用户面诊断——围栏 retire_d385_guard_limits 经真种子逐档量定。
TANSNOW_STACK_WAS="${TANSNOW_STACK-}"
TANSNOW_DEPTH_WAS="${TANSNOW_DEPTH-}"
TANSNOW_STACK=1073741824; export TANSNOW_STACK
TANSNOW_DEPTH=65536; export TANSNOW_DEPTH
# 子壳内调用：把两档撤回调用者的原值（原本未设即撤空）
restore_profile() {
  if [ -n "$TANSNOW_STACK_WAS" ]; then export TANSNOW_STACK="$TANSNOW_STACK_WAS"; else unset TANSNOW_STACK; fi
  if [ -n "$TANSNOW_DEPTH_WAS" ]; then export TANSNOW_DEPTH="$TANSNOW_DEPTH_WAS"; else unset TANSNOW_DEPTH; fi
}
[ -f "$ELF/cgen.elf" ] || { echo "找不到种子工具链：$ELF（用 TANSNOW_REPO 指向仓库根）" >&2; exit 2; }

# —— 种子对账表（sha256；与 自举/零依赖声明.md 同源）——
LEX=e85db6621935eec9464683089d3b61b2802f4d366c9930f8ba3bbbd0538dbdab
PAR=5b5d83c350c29d1c054b7887721a523d397c10ab73b6e070a5c24e22bc24c24c
COM=16e7d1cbfd31fd21e912aa23c6c8e34fda3b81b0b752d6d4398319a80dd378dd
CGN=375365dfa7ea033a53c873d5d682d936ab48cc63e26bc014d7128e2f1b6dd92c

usage() {
  echo "用法：sh 构建.sh 自检 | 程序 <源.tsnow> [参数...] | 编译 <源.tsnow> [输出.elf] | 交叉 <源.tsnow> [输出.elf] | 校验 <源.tsnow> | 凭据 <产物.elf> [源.tsnow] | 医生" >&2
  exit 2
}

assert_elf() {  # $1=产物 → 非空且带 ELF 魔数
  # D385：九件拼接后必须是一枚 ELF——空产物／半截产物从前一路流向 cp 与凭据
  # （凭据只是给空文件记了个哈希）。魔数比对用 printf 造样板，免新增外部命令。
  sz=$(wc -c < "$1")
  [ "$sz" -ge 64 ] || { echo "产码建像失败：$1 仅 $sz 字节（应为一枚完整 ELF）" >&2; exit 1; }
  printf '\177ELF' > .elfmagic
  if ! head -c 4 "$1" | cmp -s - .elfmagic; then
    rm -f .elfmagic
    echo "产码建像失败：$1 无 ELF 魔数" >&2
    exit 1
  fi
  rm -f .elfmagic
}

sha_of() {  # $1=文件 → 首列哈希（busybox sha256sum 输出「哈希  文件名」）
  # D320：旧形 `sha256sum "$1" | { read -r h _; echo "$h"; }` 在文件缺失/不可读时
  # 管道右半仍执行，输出空哈希——再被 `echo "$(sha_of …)"` 吞掉，静默写出空凭据，
  # 后续对账却报「不符」，把根因指错。此处缺失/失败一律当面红。
  if [ ! -f "$1" ]; then
    echo "sha_of：文件缺失 $1" >&2
    exit 1
  fi
  ln=$(sha256sum "$1" 2>/dev/null) || {
    echo "sha_of：哈希失败 $1" >&2
    exit 1
  }
  # 切列用 read（IFS 含空格与制表符）——不能假定分隔符只有空格
  printf '%s\n' "$ln" | { read -r h _; echo "$h"; }
}

check_seed() {  # $1=文件 $2=期望哈希（前缀）
  if [ ! -f "$1" ]; then
    echo "种子缺失（非哈希不符）：$1" >&2
    exit 1
  fi
  h=$(sha_of "$1")
  case "$h" in
    "$2"*) : ;;
    *) echo "种子对账失败：$1（期望 $2，实得 ${h:-<空>}）" >&2; exit 1 ;;
  esac
}

check_seed_soft() {  # $1=文件 $2=期望哈希 → 0/1（医生模式不退出）
  if [ ! -f "$1" ]; then
    echo "[FAIL] 缺种子：$1"
    return 1
  fi
  h=$(sha_of "$1")
  if [ "$h" = "$2" ]; then
    echo "[OK]   ${1##*/} $h"
    return 0
  fi
  echo "[FAIL] ${1##*/} 哈希不符（期望 $2，实得 $h）"
  return 1
}

resolve_src() {  # $1=源参数 → SRC_ABS/SRC_NAME/SRC_DIR/SRC_STEM
  case "$1" in
    /*) SRC_ABS="$1" ;;
    *) SRC_ABS="$ORIG_PWD/$1" ;;
  esac
  [ -f "$SRC_ABS" ] || { echo "找不到源文件：$1" >&2; exit 2; }
  SRC_NAME="${SRC_ABS##*/}"
  SRC_DIR="${SRC_ABS%/*}"
  [ -n "$SRC_DIR" ] || SRC_DIR=/
  # D098：源原名与管线中间件/种子/成品同居一暂存目录——撞名会覆盖种子 ELF
  # （哈希对账在前、cp 在后，拦不住）或被 build_image 产物覆盖，直接拒绝；
  # D176 补 表源/错误文（D153/D159 起拷入暂存的两件单源——同名源会覆盖它们）
  case "$SRC_NAME" in
    tok.txt|ast.txt|dump.txt|.elfmagic|映像件1|映像件2|映像件3|映像件4|映像件5|映像件6|映像件7|映像件8|映像件9|词法器.elf|解析器.elf|编译器.elf|cgen.elf|prog.elf|prog.a64.elf|表源.tsnow|错误文.tsnow|宽表.tsnow)
      echo "源文件名与构建中间件冲突：$SRC_NAME——请改名后重试" >&2; exit 2 ;;
  esac
  case "$SRC_NAME" in
    *.tsnow) SRC_STEM="${SRC_NAME%.tsnow}" ;;
    *) SRC_STEM="$SRC_NAME" ;;
  esac
  [ -n "$SRC_STEM" ] || { echo "源文件名不能为空：$1" >&2; exit 2; }
}

build_front() {  # $1=源文件名 $2=源目录 $3=显示标签（词法→解析→编译，末段 dump 留在 $1）
  # D197：短横线源名（-退.tsnow）不得被各段当选项——统一加 ./ 前缀；
  # 正常源名保持原样（诊断显示名不加装饰）。
  MID="$1"
  case "$MID" in
    -*) MID="./$1" ;;
  esac
  echo "构建 $3：词法…"
  rm -f ./deps.txt
  TANSNOW_DEPS=./deps.txt timeout 60 ./词法器.elf "$MID" "${2:-.}" > tok.txt
  # D197：以源名命名中间流——解析器/编译器/产码器的诊断显示用户源名而非
  # tok.txt/ast.txt/dump.txt（三段均以 argv[1] 作显示名；源文件此时已读完，
  # 覆盖安全）。尾缀「（第 N 行）」是实现行号，D092 已披露，属机制固有。
  mv tok.txt "$MID"
  echo "构建 $3：解析…"
  timeout 120  ./解析器.elf "$MID" "$SRC_ABS" > ast.txt
  mv ast.txt "$MID"
  echo "构建 $3：编译…"
  timeout 600  ./编译器.elf "$MID" > dump.txt
  mv dump.txt "$MID"
}

finish_image() {  # $1=产物：九件拼接 → 执行位 → ELF 魔数 → 清片
  # D253：九件式（头＋体 8 件；码打包写面复用缓冲，免 536MB 倍增链）
  cat 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9 > "$1"
  chmod +x "$1"
  assert_elf "$1"
  rm -f 映像件1 映像件2 映像件3 映像件4 映像件5 映像件6 映像件7 映像件8 映像件9
}

build_image() {  # $1=映像名 $2=显示标签（缺省同 $1）$3=片源（缺省 build_front 的 MID）
  label="${2:-$1}"
  src="${3:-${MID:-dump.txt}}"
  echo "构建 $label：产码建像…"
  timeout 1800 ./cgen.elf --映像 "$src" "$1" > /dev/null
  finish_image "$1"
}

build_image_a64() {  # $1=产物名 $2=显示标签 $3=片源（缺省 build_front 的 MID）
  # D256：交叉路径——cgen --a64 产 aarch64 ELF。
  # D257-3a-2d：写面并入九件式（与 x86 --映像 同走落盘九件——映像体过码打包缓冲，
  # 免「体＋全」两份逐字节拷；cgen.tsnow 自交叉得以入 1.85GiB 帽）；<输出> 参仅作模式选择。
  label="${2:-$1}"
  src="${3:-${MID:-dump.txt}}"
  echo "构建 $label：A64 产码建像…"
  timeout 1800 ./cgen.elf --a64 "$src" "$1" > /dev/null
  finish_image "$1"
}

write_sidecar() {  # $1=产物 $2=目标架构（缺省 x86-64）→ 产物尾注 4096B＋<名>.build（format=2）
  ART_FILE="$1"
  SS="$ART_FILE.build"
  TARGET="${2:-x86-64}"
  src_h=$(sha_of "$SRC_ABS")
  lx_h=$(sha_of "$ELF/词法器.elf")
  pr_h=$(sha_of "$ELF/解析器.elf")
  cm_h=$(sha_of "$ELF/编译器.elf")
  cg_h=$(sha_of "$ELF/cgen.elf")
  tool_v=$(cat "$REPO/VERSION")
  heap_in="${TANSNOW_HEAP:-default}"
  case "$heap_in" in
    default|"") heap_bytes=1985442560 ;;
    *[!0-9]*) echo "凭据：TANSNOW_HEAP 须为十进制字节数：$heap_in" >&2; exit 1 ;;
    *) heap_bytes=$heap_in ;;
  esac
  [ "$heap_bytes" -le 1099511627776 ] || { echo "凭据：堆帽超 1TiB：$heap_bytes" >&2; exit 1; }
  # 精确库闭包：词法器 TANSNOW_DEPS 清单（v1/v2 已装载绝对路径，去重）＋逐库哈希
  LIBMAN="./libs.manifest"
  : > "$LIBMAN"
  lib_count=0
  if [ -f ./deps.txt ]; then
    while IFS= read -r lp; do
      [ -n "$lp" ] || continue
      lh=$(sha_of "$lp")
      # 仓内标准库路径归一为仓根相对（跨检出位置仍逐字节同）；仓外库保留绝对路径
      case "$lp" in
        "$REPO"/*) mp=${lp#"$REPO"/} ;;
        *) mp=$lp ;;
      esac
      printf '%s	%s\n' "$mp" "$lh" >> "$LIBMAN"
      lib_count=$((lib_count + 1))
    done < ./deps.txt
  fi
  libs_h=$(sha_of "$LIBMAN")
  # 构建元数据尾注（固定 4096B：ELF 加载器忽略尾随字节；先于产物哈希写入）
  TR="./trailer.raw"
  {
    echo "TSNOW-BUILD v2"
    echo "tool=$tool_v"
    echo "target=$TARGET"
    echo "heap_bytes=$heap_bytes"
    echo "source=$SRC_NAME"
    echo "source_sha256=$src_h"
    echo "seed.lexer=$lx_h"
    echo "seed.parser=$pr_h"
    echo "seed.compiler=$cm_h"
    echo "seed.cgen=$cg_h"
    echo "lib_path=$TANSNOW_LIB_DECL"
    echo "libs_count=$lib_count"
    echo "libs_sha256=$libs_h"
    i=0
    while IFS= read -r line; do
      i=$((i + 1))
      printf 'lib.%s=%s\n' "$i" "$line"
    done < "$LIBMAN"
  } > "$TR"
  rawsz=$(wc -c < "$TR")
  [ "$rawsz" -lt 4096 ] || { echo "凭据：构建元数据超长（$rawsz ≥ 4096）" >&2; exit 1; }
  pad=$((4096 - rawsz))
  if [ "$pad" -gt 0 ]; then
    printf '%*s' "$pad" '' >> "$TR"
  fi
  cat "$TR" >> "$ART_FILE"
  art_h=$(sha_of "$ART_FILE")
  {
    echo "format=2"
    echo "tool=$tool_v"
    echo "target=$TARGET"
    echo "heap=$heap_in"
    echo "heap_bytes=$heap_bytes"
    echo "source=$SRC_NAME"
    echo "source_sha256=$src_h"
    echo "seed.lexer=$lx_h"
    echo "seed.parser=$pr_h"
    echo "seed.compiler=$cm_h"
    echo "seed.cgen=$cg_h"
    echo "lib_path=$TANSNOW_LIB_DECL"
    echo "libs_count=$lib_count"
    echo "libs_sha256=$libs_h"
    echo "artifact=${ART_FILE##*/}"
    echo "artifact_sha256=$art_h"
  } > "$SS"
  echo "凭据：$SS"
}

verify_sidecar() {  # $1=产物 [$2=源] → 凭据＋产物尾注＋当前种子/源/库逐项核验，任一不符 exit 1
  ELF_IN="$1"
  SRC_HINT="${2:-}"
  [ -f "$ELF_IN" ] || { echo "找不到产物：$ELF_IN" >&2; exit 2; }
  SS="$ELF_IN.build"
  [ -f "$SS" ] || { echo "找不到凭据：$SS" >&2; exit 2; }
  # B1：凭据校验中途任何 set -e／exit 也清掉 TR/TM（清理不再只走函数末尾正常路径）
  TR=
  TM=
  trap '[ -z "$TR" ] || rm -f "$TR"; [ -z "$TM" ] || rm -f "$TM"' EXIT
  fmt=; tool=; src=; src_h=; lx=; pr=; cm=; cg=; art=; art_h=; tgt=; heap=
  heap_bytes=; lib_path=; libs_count=; libs_sha256=
  while IFS='=' read -r k v; do
    case "$k" in
      format) fmt="$v" ;;
      tool) tool="$v" ;;
      target) tgt="$v" ;;
      heap) heap="$v" ;;
      heap_bytes) heap_bytes="$v" ;;
      source) src="$v" ;;
      source_sha256) src_h="$v" ;;
      seed.lexer) lx="$v" ;;
      seed.parser) pr="$v" ;;
      seed.compiler) cm="$v" ;;
      seed.cgen) cg="$v" ;;
      lib_path) lib_path="$v" ;;
      libs_count) libs_count="$v" ;;
      libs_sha256) libs_sha256="$v" ;;
      artifact) art="$v" ;;
      artifact_sha256) art_h="$v" ;;
    esac
  done < "$SS"
  fail=0
  bad() { echo "[FAIL] $*"; fail=1; }
  ver_now=$(cat "$REPO/VERSION" 2>/dev/null || echo 未知)
  [ "$fmt" = 2 ] || bad "凭据格式未知/过旧（须 format=2，旧凭据请重新编译）：${fmt:-<缺>}"
  [ -n "$art_h" ] && [ "$art_h" = "$(sha_of "$ELF_IN")" ] || bad "产物哈希不符"
  [ -n "$lx" ] && [ "$lx" = "$(sha_of "$ELF/词法器.elf")" ] || bad "词法器种子不符"
  [ -n "$pr" ] && [ "$pr" = "$(sha_of "$ELF/解析器.elf")" ] || bad "解析器种子不符"
  [ -n "$cm" ] && [ "$cm" = "$(sha_of "$ELF/编译器.elf")" ] || bad "编译器种子不符"
  [ -n "$cg" ] && [ "$cg" = "$(sha_of "$ELF/cgen.elf")" ] || bad "cgen 种子不符"
  [ -n "$tool" ] || bad "凭据缺 tool"
  [ "$tool" = "$ver_now" ] || bad "工具版本不符（凭据 ${tool:-<缺>}，现 $ver_now）"
  [ -n "$src" ] || bad "凭据缺 source"
  [ -n "$src_h" ] || bad "凭据缺 source_sha256"
  [ "$art" = "${ELF_IN##*/}" ] || bad "凭据 artifact 名不符（$art）"
  # —— 产物尾注（TSNOW-BUILD v2，末 4096B）：target/heap/种子/源/库闭包与凭据对账 ——
  TR=$(mktemp "${TMPDIR:-/tmp}/tansnowt.XXXXXX")
  TM=$(mktemp "${TMPDIR:-/tmp}/tansnowl.XXXXXX")
  : > "$TM"
  tr_head=
  if [ "$(wc -c < "$ELF_IN")" -ge 4096 ]; then
    tail -c 4096 "$ELF_IN" > "$TR"
    tr_head=$(head -n 1 "$TR")
  fi
  [ "$tr_head" = "TSNOW-BUILD v2" ] || bad "产物缺构建元数据尾注（TSNOW-BUILD v2）"
  t_tool=; t_tgt=; t_heap_b=; t_src=; t_src_h=; t_lx=; t_pr=; t_cm=; t_cg=
  t_lib_path=; t_libs_count=; t_libs_sha=; t_lib_lines=0
  if [ "$tr_head" = "TSNOW-BUILD v2" ]; then
    while IFS= read -r line; do
      case "$line" in
        "TSNOW-BUILD v2"|"") continue ;;
      esac
      case "$line" in
        *=*) ;;
        *) continue ;;
      esac
      k=${line%%=*}
      v=${line#*=}
      case "$k" in
        tool) t_tool="$v" ;;
        target) t_tgt="$v" ;;
        heap_bytes) t_heap_b="$v" ;;
        source) t_src="$v" ;;
        source_sha256) t_src_h="$v" ;;
        seed.lexer) t_lx="$v" ;;
        seed.parser) t_pr="$v" ;;
        seed.compiler) t_cm="$v" ;;
        seed.cgen) t_cg="$v" ;;
        lib_path) t_lib_path="$v" ;;
        libs_count) t_libs_count="$v" ;;
        libs_sha256) t_libs_sha="$v" ;;
        lib.*) printf '%s\n' "$v" >> "$TM"; t_lib_lines=$((t_lib_lines + 1)) ;;
      esac
    done < "$TR"
    [ "$tool" = "$t_tool" ] || bad "凭据 tool 与产物元数据不符（$tool vs $t_tool）"
    [ "$tgt" = "$t_tgt" ] || bad "凭据 target 与产物元数据不符（$tgt vs $t_tgt）"
    [ "$heap_bytes" = "$t_heap_b" ] || bad "凭据 heap_bytes 与产物元数据不符（$heap_bytes vs $t_heap_b）"
    [ "$src" = "$t_src" ] || bad "凭据 source 与产物元数据不符（$src vs $t_src）"
    [ "$src_h" = "$t_src_h" ] || bad "凭据 source_sha256 与产物元数据不符"
    [ "$lx" = "$t_lx" ] || bad "凭据 seed.lexer 与产物元数据不符"
    [ "$pr" = "$t_pr" ] || bad "凭据 seed.parser 与产物元数据不符"
    [ "$cm" = "$t_cm" ] || bad "凭据 seed.compiler 与产物元数据不符"
    [ "$cg" = "$t_cg" ] || bad "凭据 seed.cgen 与产物元数据不符"
    [ "$lib_path" = "$t_lib_path" ] || bad "凭据 lib_path 与产物元数据不符"
    [ "$libs_count" = "$t_libs_count" ] || bad "凭据 libs_count 与产物元数据不符"
    [ "$libs_sha256" = "$t_libs_sha" ] || bad "凭据 libs_sha256 与产物元数据不符"
  fi
  # target 与产物 ELF e_machine 对拍（ELF64 头 offset 18 LE u16：62=x86-64／183=aarch64）
  mach_line=$(od -An -tu2 -j 18 -N 2 "$ELF_IN")
  set -- $mach_line
  mach="${1:-}"
  case "$mach" in
    62) elf_tgt=x86-64 ;;
    183) elf_tgt=aarch64 ;;
    *) elf_tgt="未知($mach)" ;;
  esac
  [ "$elf_tgt" = "$tgt" ] || bad "产物 ELF e_machine=$mach（$elf_tgt）与凭据 target=$tgt 不符"
  [ "$elf_tgt" = "$t_tgt" ] || bad "产物 ELF e_machine=$mach（$elf_tgt）与元数据 target=$t_tgt 不符"
  # heap：原始值解析为字节数后与 heap_bytes／尾注三方对账；域 0..1TiB
  case "${heap:-}" in
    default|"") heap_num=1985442560 ;;
    *[!0-9]*) heap_num=; bad "凭据 heap 须为 default 或十进制字节数：${heap:-<缺>}" ;;
    *) heap_num=$heap ;;
  esac
  if [ -n "$heap_num" ]; then
    [ "$heap_num" -le 1099511627776 ] || bad "凭据 heap 超 1TiB：$heap_num"
    [ "$heap_num" = "$heap_bytes" ] || bad "凭据 heap（$heap→$heap_num）与 heap_bytes=$heap_bytes 不符"
    [ "$heap_num" = "$t_heap_b" ] || bad "凭据 heap（$heap_num）与产物元数据 heap_bytes=$t_heap_b 不符"
  fi
  # 库闭包：摘要重算＋条数＋逐库当前哈希；TANSNOW_LIB 声明值比对
  if [ -z "$libs_sha256" ]; then
    bad "凭据缺 libs_sha256（旧凭据请重新编译）"
  else
    now_libs_h=$(sha_of "$TM")
    [ "$now_libs_h" = "$libs_sha256" ] || bad "库闭包摘要不符（清单/元数据被改）"
    [ "$t_lib_lines" = "$libs_count" ] || bad "库闭包条数不符（元数据 $t_lib_lines vs 凭据 ${libs_count:-<缺>}）"
    TAB=$(printf '\t')
    while IFS="$TAB" read -r lp lh; do
      [ -n "$lp" ] || continue
      case "$lp" in
        /*) rp=$lp ;;
        *) rp="$REPO/$lp" ;;
      esac
      if [ ! -f "$rp" ]; then
        bad "库依赖缺失：$lp（查 $rp）"
      else
        now_lh=$(sha_of "$rp")
        [ "$now_lh" = "$lh" ] || bad "库依赖哈希不符：$lp（库已改动——请重新编译）"
      fi
    done < "$TM"
  fi
  [ "${TANSNOW_LIB_DECL:-}" = "${lib_path:-}" ] || bad "当前 TANSNOW_LIB 声明（${TANSNOW_LIB_DECL:-<空>}）与凭据 lib_path（${lib_path:-<空>}）不符"
  src_note="源不可定位（可作第二参数显式给出）"
  if [ -n "$src" ]; then
    s=
    if [ -n "$SRC_HINT" ]; then
      case "$SRC_HINT" in
        /*) s="$SRC_HINT" ;;
        *) s="$ORIG_PWD/$SRC_HINT" ;;
      esac
    else
      for c in "${ELF_IN%/*}/$src" "$ORIG_PWD/$src"; do
        if [ -f "$c" ]; then s="$c"; break; fi
      done
    fi
    if [ -z "$s" ]; then
      src_note="源不可定位：$src（未核）"
    elif [ ! -f "$s" ]; then
      bad "源不存在：$s"
    elif [ "$(sha_of "$s")" = "$src_h" ]; then
      src_note="源哈希相符：$s"
    else
      bad "源哈希不符：$s（源已改动——产物不可复现，请重新编译）"
    fi
  fi
  rm -f "$TR" "$TM"
  if [ "$fail" -ne 0 ]; then
    echo "凭据核验失败：$ELF_IN" >&2
    exit 1
  fi
  echo "凭据核验通过：$ELF_IN（tool=$tool，target=$tgt，heap=$heap，source=$src，libs=${libs_count:-0}）"
  echo "  $src_note"
}

doctor() {
  fail=0
  echo "昙雪 医生（doctor）"
  echo "版本：$(cat "$REPO/VERSION" 2>/dev/null || echo 未知)"
  echo "仓库：$REPO"
  echo "库搜索路径：$TANSNOW_LIB"
  echo "交叉目标：aarch64（构建.sh 交叉；运行需外部 qemu-aarch64，非工具链依赖）"
  echo "内核：$(uname -s 2>/dev/null) $(uname -m 2>/dev/null)"
  [ "$(uname -s 2>/dev/null)" = Linux ] || { echo "[FAIL] 需要 Linux 内核（Windows 请用 WSL2）"; fail=1; }
  [ "$(uname -m 2>/dev/null)" = x86_64 ] || { echo "[FAIL] 需要 x86-64"; fail=1; }
  for c in sha256sum mktemp timeout cp chmod cat grep wc sh mv cmp head dirname mkdir rm uname od tail; do
    command -v "$c" >/dev/null 2>&1 || { echo "[FAIL] 缺少命令：$c"; fail=1; }
  done
  # D385：运行时自管栈的工具链档位（不读 ulimit；用户程序缺省档 4 MiB／2000 帧）
  echo "工具链档位：栈 $TANSNOW_STACK 字节／帧数上限 $TANSNOW_DEPTH（运行时自管栈；用户程序缺省 4 MiB／2000 帧）"
  check_seed_soft "$ELF/词法器.elf" "$LEX" || fail=1
  check_seed_soft "$ELF/解析器.elf" "$PAR" || fail=1
  check_seed_soft "$ELF/编译器.elf" "$COM" || fail=1
  check_seed_soft "$ELF/cgen.elf" "$CGN" || fail=1
  # 随装四示例工具依赖的七个标准库件（安装树缺库时 doctor 不得全绿）
  for lf in 规范 差异 排版 哈希 双语 匹配 规范化; do
    [ -f "$REPO/库/$lf.tsnow" ] || { echo "[FAIL] 缺少随树标准库：$REPO/库/$lf.tsnow"; fail=1; }
  done
  if [ "$fail" -ne 0 ]; then
    echo "医生：$fail 项未通过" >&2
    exit 1
  fi
  echo "医生：全部通过"
}

# —— 无工作目录模式（医生/凭据）先走：它们不编译、不落产物 ——
case "$MODE" in
  医生|doctor) doctor; exit 0 ;;
  凭据|verify)
    [ -n "${2:-}" ] || usage
    case "$2" in
      /*) ART="$2" ;;
      *) ART="$ORIG_PWD/$2" ;;
    esac
    verify_sidecar "$ART" "${3:-}"
    exit 0 ;;
  -h|--help|help) usage ;;
esac

# 纯输入先验（档案 §九.20「先验纯输入再做 OS 操作」）：模式与源文件在建暂存目录、
# 拷种子、哈希对账**之前**验完——无效模式、缺源、源名撞中间件即时报出。曾：先拷
# 四段种子并打印「种子对账 4/4 OK」再报用法／缺源，把输入错指向工具链。
case "$MODE" in
  自检) ;;
  程序|编译|交叉|校验)
    [ -n "${2:-}" ] || usage
    resolve_src "$2" ;;
  *) usage ;;
esac

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tansnowbuild.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
cp "$ELF/词法器.elf" "$ELF/解析器.elf" "$ELF/编译器.elf" "$ELF/cgen.elf" "$WORK"/
cp "$SRC/表源.tsnow" "$WORK"/
cp "$SRC/错误文.tsnow" "$WORK"/
cp "$SRC/宽表.tsnow" "$WORK"/
chmod +x "$WORK"/词法器.elf "$WORK"/解析器.elf "$WORK"/编译器.elf "$WORK"/cgen.elf
cd "$WORK"

check_seed 词法器.elf "$LEX"
check_seed 解析器.elf "$PAR"
check_seed 编译器.elf "$COM"
check_seed cgen.elf "$CGN"
echo "种子对账 4/4 OK"

if [ "$MODE" = 程序 ]; then
  cp "$SRC_ABS" "./$SRC_NAME"
  shift 2
  build_front "$SRC_NAME" "$SRC_DIR" prog.elf
  build_image prog.elf prog.elf
  echo "编译完成（$(wc -c < prog.elf) 字节），真跑："
  # D385：用户产物按调用者的原档位跑（工具链档位不外溢到被测程序）
  if [ -n "$TANSNOW_RUNDIR" ]; then
    # 运行上下文目录（程序读写数据文件的落点；多次调用共享＝题际/数据依赖语义），
    # 归调用方管理；缺省＝独立临时目录（编译卫生，跑毕即焚）
    mkdir -p "$TANSNOW_RUNDIR"
    cd "$TANSNOW_RUNDIR"
    ( restore_profile; exec timeout 30 "$WORK/prog.elf" "$@" )
    exit $?
  fi
  ( restore_profile; exec timeout 30 ./prog.elf "$@" )
  exit $?
fi

if [ "$MODE" = 编译 ]; then
  OUT_ARG="${3:-}"
  case "$OUT_ARG" in
    "") OUT="${SRC_DIR%/}/${SRC_STEM}.elf" ;;
    /*) OUT="$OUT_ARG" ;;
    *) OUT="$ORIG_PWD/$OUT_ARG" ;;
  esac
  if [ -d "$OUT" ]; then
    OUT="${OUT%/}/${SRC_STEM}.elf"
  fi
  [ "$OUT" != "$SRC_ABS" ] || { echo "输出不能覆盖源文件：$OUT" >&2; exit 2; }
  cp "$SRC_ABS" "./$SRC_NAME"
  build_front "$SRC_NAME" "$SRC_DIR" "${OUT##*/}"
  build_image prog.elf "${OUT##*/}"
  cp prog.elf "$OUT"
  chmod +x "$OUT"
  write_sidecar "$OUT" x86-64
  echo "编译完成（$(wc -c < "$OUT") 字节，含 4096B 构建尾注）：$OUT"
  exit 0
fi

if [ "$MODE" = 交叉 ]; then
  OUT_ARG="${3:-}"
  case "$OUT_ARG" in
    "") OUT="${SRC_DIR%/}/${SRC_STEM}.a64.elf" ;;
    /*) OUT="$OUT_ARG" ;;
    *) OUT="$ORIG_PWD/$OUT_ARG" ;;
  esac
  if [ -d "$OUT" ]; then
    OUT="${OUT%/}/${SRC_STEM}.a64.elf"
  fi
  [ "$OUT" != "$SRC_ABS" ] || { echo "输出不能覆盖源文件：$OUT" >&2; exit 2; }
  cp "$SRC_ABS" "./$SRC_NAME"
  build_front "$SRC_NAME" "$SRC_DIR" "${OUT##*/}"
  build_image_a64 prog.a64.elf "${OUT##*/}"
  cp prog.a64.elf "$OUT"
  chmod +x "$OUT"
  write_sidecar "$OUT" aarch64
  echo "交叉编译完成（$(wc -c < "$OUT") 字节，含 4096B 构建尾注，目标 aarch64）：$OUT"
  exit 0
fi

if [ "$MODE" = 校验 ]; then
  cp "$SRC_ABS" "./$SRC_NAME"
  # 到编译器为止：词法/语法/大部分语义错在此显形；产码层内部错误仍只在
  # 编译/程序 模式出现（手册 §1.1 记边界）。不写 dump 之外任何产物。
  build_front "$SRC_NAME" "$SRC_DIR" "$SRC_NAME"
  echo "校验通过：$SRC_NAME"
  exit 0
fi

if [ "$MODE" != 自检 ]; then
  usage
fi

# —— 自检：四段各自经种子链全原生重建，与种子逐字节对拍（fixpoint）——
# D278 帽分档：自举档 3.0GiB——种子与重建产物同帽方得 fixpoint；用户产物（程序/编译/交叉
# 路径）不设此变量，帽走 cgen.tsnow 堆缺省 1.85GiB。与 build/reseed/hostbuild_stage0.sh
# HEAP 同值（c0 由宿主建亦 3.0——梯子 c1==c0 的同帽前提）。
TANSNOW_HEAP=3221225472; export TANSNOW_HEAP
for S in 词法器 解析器 编译器 cgen; do
  cp "$SRC/$S.tsnow" .
  # D385：解析器第二参＝源路径（诊断取原文用）——自检档从前漏设，展开为空串
  SRC_ABS="$SRC/$S.tsnow"
  build_front "$S.tsnow" . "新$S.elf"
  build_image "新$S.elf" "新$S.elf"
  if cmp -s "新$S.elf" "$S.elf"; then
    echo "$S 幕 fixpoint OK（$(wc -c < "新$S.elf") 字节）"
  else
    echo "$S 幕 DIFF：重建与种子不一致" >&2
    cmp "新$S.elf" "$S.elf" || true
    exit 1
  fi
done
echo "自检 OK：四幕 fixpoint 全绿——全仓仅凭四段 ELF＋四段源可复现构建"
