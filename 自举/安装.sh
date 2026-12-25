#!/bin/sh
# 「昙雪」安装脚本（D197）——不可变版本树＋垫片。
#
# 设计取经（官方文档只读、未上传项目信息；取证见《设计决策.md》D197）：
#   - Cargo/Go：安装到 <root>/bin，**不自动改 PATH**（改 profile 是用户的事）；
#   - mise/asdf：版本目录＋垫片（shim）分发；`doctor` 自检；
#   - GNU DESTDIR：分阶段安装（PREFIX 下相对结构不变）。
# 弃粕：不联网、不自动下载、不做包管理、不写注册表、不静默回退系统同名程序。
#
# 用法：
#   sh 自举/安装.sh [前缀] [--with-host=<归档宿主路径>]
#   前缀缺省 $HOME/.local；安装树＝<前缀>/tansnow/<版本>/，垫片＝<前缀>/bin/tansnow。
#   卸载＝删 <前缀>/tansnow/<版本>（current 指向别的版本时先改 current）。
#
# 纪律：Windows 请在 WSL2 的 Linux 文件系统内安装（/mnt 下 9p 有缓存假象）。

set -e

SRC=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
VER=$(cat "$SRC/VERSION" 2>/dev/null || true)
PREFIX="${HOME:-/tmp}/.local"
HOST=""

for arg in "$@"; do
  case "$arg" in
    --with-host=*) HOST="${arg#--with-host=}" ;;
    -h|--help)
      echo "用法：sh 自举/安装.sh [前缀] [--with-host=<归档宿主路径>]"
      exit 0
      ;;
    -*)
      echo "未知选项：$arg" >&2
      exit 2
      ;;
    *) PREFIX="$arg" ;;
  esac
done

case "$PREFIX" in
  /*) ;;
  *) PREFIX="$(pwd)/$PREFIX" ;;
esac
[ -n "$PREFIX" ] && [ "$PREFIX" != "/" ] || { echo "前缀不能为空或 /" >&2; exit 2; }
[ -n "$VER" ] || { echo "读不到 VERSION：$SRC/VERSION" >&2; exit 2; }
case "$VER" in
  ""|"."|".."|*/*|*..*|*[!A-Za-z0-9._-]*) echo "VERSION 非法：$VER" >&2; exit 2 ;;
esac
# 先验全部必备输入再毁旧树（任一缺即退出——绝不 rm 后才发现缺件、毁掉可用安装）
REQUIRED="自举/构建.sh 自举/表源.tsnow 自举/错误文.tsnow 自举/宽表.tsnow VERSION 自举/elf/词法器.elf 自举/elf/解析器.elf 自举/elf/编译器.elf 自举/elf/cgen.elf 示例/规范.tsnow 示例/双语转写.tsnow 示例/脱糖.tsnow 示例/一致.tsnow 库/规范.tsnow 库/差异.tsnow 库/排版.tsnow 库/哈希.tsnow 库/双语.tsnow 库/匹配.tsnow 库/规范化.tsnow"
for f in $REQUIRED; do
  [ -f "$SRC/$f" ] || { echo "安装源缺件：$SRC/$f" >&2; exit 2; }
done
if [ -n "$HOST" ]; then
  [ -f "$HOST" ] || { echo "找不到归档宿主：$HOST" >&2; exit 2; }
fi

DEST="$PREFIX/tansnow/$VER"
BIN="$PREFIX/bin"
[ "$DEST" != "/" ] || { echo "安装目录不能是 /" >&2; exit 2; }

# 同版本重装＝整棵替换（只动 <前缀>/tansnow/<版本>，不碰别处）。
# D385：先在旁边装整棵新树、验过必备件再换入。旧法先 rm -rf 再逐件 cp——中途
# 失败（磁盘满、只读挂载）即留下半棵树，而 current 仍指着它，垫片当场损坏。
# 换入＝两次改名（旧树让位→新树就位），窗口只有一条 rename；换入失败把旧树放回。
STAGE="$PREFIX/tansnow/.new.$$"
OLD="$PREFIX/tansnow/.old.$$"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$PREFIX/tansnow" "$STAGE/自举/elf" "$BIN"
cp "$SRC/自举/构建.sh" "$SRC/自举/表源.tsnow" "$SRC/自举/错误文.tsnow" "$SRC/自举/宽表.tsnow" "$STAGE/自举/"
cp "$SRC/自举/elf/词法器.elf" "$SRC/自举/elf/解析器.elf" \
   "$SRC/自举/elf/编译器.elf" "$SRC/自举/elf/cgen.elf" "$STAGE/自举/elf/"
cp "$SRC/VERSION" "$STAGE/"
# D199：标准库随安装树分发——构建.sh 把工具链根追加为库搜索路径最后一环，
# 安装后 `库 【库/JSON.tsnow】` 在任意项目目录可用（不必再指回仓库）。
[ -d "$SRC/库" ] || { echo "安装源缺标准库目录：$SRC/库" >&2; exit 2; }
cp -R "$SRC/库" "$STAGE/"
# 示例工具随安装树分发：规范（LSP 的 textDocument/formatting 规则单源，经宿主子进程执行，
# 只从 TANSNOW_LIB 声明环或宿主可执行文件所在的安装树取、不从被打开的工作区取）＋
# 双语转写／脱糖／一致（命令行工具，依赖全在已随树安装的 库/）。四者已入 REQUIRED：
# 源缺件先报、不毁旧树；安装后可直接 `tansnow run <版本树>/示例/<工具>.tsnow …`。
mkdir -p "$STAGE/示例"
cp "$SRC/示例/规范.tsnow" "$SRC/示例/双语转写.tsnow" \
   "$SRC/示例/脱糖.tsnow" "$SRC/示例/一致.tsnow" "$STAGE/示例/"
if [ -f "$SRC/自举/零依赖声明.md" ]; then
  cp "$SRC/自举/零依赖声明.md" "$STAGE/自举/"
fi
if [ -n "$HOST" ]; then
  mkdir -p "$STAGE/host"
  cp "$HOST" "$STAGE/host/tansnow"
  chmod +x "$STAGE/host/tansnow"
fi
# 新树验毕才换入（任一缺件即退出——旧安装原封不动）
for f in $REQUIRED; do
  [ -f "$STAGE/$f" ] || { echo "安装不完整：$STAGE/$f（旧安装未动）" >&2; exit 1; }
done
if [ -d "$DEST" ]; then
  mv "$DEST" "$OLD"
fi
if mv "$STAGE" "$DEST"; then
  rm -rf "$OLD"
  trap - EXIT
else
  if [ -d "$OLD" ]; then
    if ! mv "$OLD" "$DEST"; then
      echo "安装失败：无法把新树换入 $DEST；旧树未能放回，保留在 $OLD（请手动移回 $DEST）" >&2
      exit 1
    fi
  fi
  echo "安装失败：无法把新树换入 $DEST" >&2
  exit 1
fi

# current 原子换指（先写临时文件再 mv；多版本可并存）
printf '%s\n' "$VER" > "$PREFIX/tansnow/current.tmp"
mv "$PREFIX/tansnow/current.tmp" "$PREFIX/tansnow/current"

cat > "$BIN/tansnow" <<'SHIM'
#!/bin/sh
# 昙雪垫片（D197）——由 安装.sh 生成；自解析安装树，不修改 PATH、不联网。
set -e

self="$0"
if command -v readlink >/dev/null 2>&1; then
  resolved=$(readlink -f "$self" 2>/dev/null || true)
  if [ -n "$resolved" ]; then self="$resolved"; fi
fi
bin_dir=$(CDPATH= cd "$(dirname "$self")" && pwd)
prefix=${TANSNOW_PREFIX:-$(CDPATH= cd "$bin_dir/.." && pwd)}
current=$(cat "$prefix/tansnow/current" 2>/dev/null || true)
if [ -z "$current" ]; then
  echo "tansnow：安装树损坏（缺 $prefix/tansnow/current）——请重跑 安装.sh" >&2
  exit 2
fi
root="$prefix/tansnow/$current"
if [ ! -f "$root/自举/构建.sh" ]; then
  echo "tansnow：安装树损坏（缺 $root/自举/构建.sh）" >&2
  exit 2
fi

usage() {
  cat >&2 <<'EOF'
用法：tansnow <命令> [参数...]
  run|程序 <源.tsnow> [参数...]   编译并运行（临时目录，不落产物）
  build|编译 <源.tsnow> [输出]     编译为 ELF（默认 <源目录>/<名>.elf，写 .build 凭据）
  cross|交叉 <源.tsnow> [输出]     交叉编译为 aarch64 ELF（默认 <名>.a64.elf；D256）
  check|校验 <源.tsnow>            只做词法/解析/编译检查，不产码
  verify|凭据 <产物.elf>           核验 .build 凭据
  doctor|医生                      自检安装树与四段种子
  lsp                              启动 LSP（需已安装归档宿主）
  doc <文件.tsnow>                 文档抽取＋例检（需已安装归档宿主）
  version                          打印版本
  <源.tsnow>                       等同 run
EOF
}

cmd=${1:-help}
if [ $# -gt 0 ]; then shift; fi
case "$cmd" in
  run|程序) exec sh "$root/自举/构建.sh" 程序 "$@" ;;
  build|编译) exec sh "$root/自举/构建.sh" 编译 "$@" ;;
  cross|交叉) exec sh "$root/自举/构建.sh" 交叉 "$@" ;;
  check|校验) exec sh "$root/自举/构建.sh" 校验 "$@" ;;
  verify|凭据) exec sh "$root/自举/构建.sh" 凭据 "$@" ;;
  doctor|医生) exec sh "$root/自举/构建.sh" 医生 ;;
  version|--version|-V) cat "$root/VERSION" ;;
  lsp)
    if [ -x "$root/host/tansnow" ]; then exec "$root/host/tansnow" --lsp; fi
    echo "tansnow：未安装 LSP 宿主——在仓库 cargo build --release 后重跑 安装.sh --with-host=target/release/tansnow" >&2
    exit 2
    ;;
  doc)
    if [ -x "$root/host/tansnow" ]; then exec "$root/host/tansnow" --doc "$@"; fi
    echo "tansnow：未安装归档宿主——在仓库 cargo build --release 后重跑 安装.sh --with-host=target/release/tansnow" >&2
    exit 2
    ;;
  help|--help|-h) usage; exit 0 ;;
  *.tsnow) exec sh "$root/自举/构建.sh" 程序 "$cmd" "$@" ;;
  *)
    echo "tansnow：未知命令：$cmd" >&2
    usage
    exit 2
    ;;
esac
SHIM
chmod +x "$BIN/tansnow"

echo "安装完成：$DEST"
echo "垫片：$BIN/tansnow"
case ":$PATH:" in
  *":$BIN:"*) echo "PATH 已含 $BIN" ;;
  *)
    echo "把下面一行加入 shell 配置（本脚本不改你的 profile）："
    echo "  export PATH=\"$BIN:\$PATH\""
    ;;
esac
echo "验证：tansnow version && tansnow doctor"
