#!/bin/bash
# Build the resident KPM loader agent against an arbitrary GKI kernel tree.
# All kernel symbols are resolved at runtime; the ONLY compile-time ABI binding
# is the kernel's struct module layout (via .gnu.linkonce.this_module).
# check_layout.py gates the output against the target's BTF before shipping.
set -euo pipefail

# ---- inputs (env overrides) ----
KDIR="${KDIR:?set KDIR to the prepared kernel tree}"
SRC="${SRC:-$(cd "$(dirname "$0")/.." && pwd)/src}"
CONFIG="${CONFIG:?set CONFIG to the target /proc/config.gz (or .config)}"
OUT="${OUT:-$PWD/kpm_host.ko}"
CLANG_BIN="${CLANG_BIN:-}"              # dir containing clang/llvm-ar/ld.lld/...
HOSTFLAGS="${HOSTFLAGS:--Wno-error}"    # work around newer host gcc -Werror in libbpf

echo "[*] KDIR=$KDIR"
echo "[*] SRC =$SRC"
echo "[*] CFG =$CONFIG"
echo "[*] OUT =$OUT"

# ---- install target config ----
if gzip -t "$CONFIG" 2>/dev/null; then
  zcat "$CONFIG" > "$KDIR/.config"
else
  cp "$CONFIG" "$KDIR/.config"
fi

# Qualcomm GKI config references abi_symbollist.raw; create empty whitelist
# so modpost/ksyms checks don't fail on a missing file.
touch "$KDIR/abi_symbollist.raw"

if [ -n "$CLANG_BIN" ]; then
  export PATH="$CLANG_BIN:$PATH"
fi
CLANG="$(command -v clang || true)"
[ -n "$CLANG" ] || { echo "FATAL: clang not found"; exit 1; }
BINDIR="$(dirname "$CLANG")"
echo "[*] clang: $CLANG ($($CLANG --version | head -1))"

TVARS=(ARCH=arm64 LLVM=1 LLVM_IAS=1 CC="$CLANG" HOSTCC=gcc
       HOSTCFLAGS="$HOSTFLAGS" HOSTLDFLAGS=""
       NM="$BINDIR/llvm-nm" AR="$BINDIR/llvm-ar" LD="$BINDIR/ld.lld"
       OBJCOPY="$BINDIR/llvm-objcopy" CROSS_COMPILE=aarch64-linux-gnu-)

# ---- non-interactive config sync + prepare ----
echo "[*] olddefconfig"
make -C "$KDIR" "${TVARS[@]}" olddefconfig >/tmp/agent_cfg.log 2>&1 \
  || { echo "olddefconfig failed:"; tail -20 /tmp/agent_cfg.log; exit 1; }

echo "[*] prepare / modules_prepare"
make -C "$KDIR" "${TVARS[@]}" prepare modules_prepare >/tmp/agent_prep.log 2>&1 \
  || { echo "prepare WARN/FAIL (non-blocking):"; tail -10 /tmp/agent_prep.log; }

# module.lds is needed to link .ko; generate directly if prepare stopped early
if [ ! -f "$KDIR/scripts/module.lds" ]; then
  echo "[*] generate scripts/module.lds"
  "$CLANG" -E -P -D__ASSEMBLY__ \
    -I"$KDIR/arch/arm64/include" -I"$KDIR/include" \
    -include "$KDIR/include/generated/autoconf.h" \
    -include "$KDIR/include/linux/kconfig.h" \
    -DCC_IS_CLANG -DCONFIG_64BIT -D__KERNEL__ \
    -isystem "$($CLANG -print-file-name=include)" \
    "$KDIR/scripts/module.lds.S" -o "$KDIR/scripts/module.lds" \
    || { echo "module.lds generation failed"; tail -20 /tmp/agent_prep.log; exit 1; }
fi

# ---- build the agent ----
echo "[*] build agent"
make -C "$KDIR" "${TVARS[@]}" \
  KCFLAGS="-fsanitize-cfi-canonical-jump-tables -ffixed-x18" \
  M="$SRC" modules 2>&1 | tail -40

KO="$SRC/kpm_host.ko"
[ -f "$KO" ] || { echo "FATAL: $KO not produced"; exit 1; }
mkdir -p "$(dirname "$OUT")"
cp -f "$KO" "$OUT"
echo "[*] built $OUT ($(stat -c %s "$OUT") bytes)"
modinfo -F vermagic "$OUT" || true
