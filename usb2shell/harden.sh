#!/bin/sh
# usb2shell (CVE-2026-98232) stop-gap: keep usb-storage/uas from loading until the kernel is updated.
#   harden.sh            show the plan only (default, changes nothing)
#   harden.sh --apply    write one modprobe.d file (root)
#   harden.sh --undo     remove that file (root)
# It never unloads drivers, touches mounts, rebuilds initramfs or reboots; those steps are printed for the operator.
ROOT=${ROOT:-}
KREL=${KREL:-$(uname -r)}
CONF="$ROOT/etc/modprobe.d/usb2shell-cve-2026-98232.conf"
TAG="# usb2shell-harden: CVE-2026-98232 stop-gap"
fail() { echo "STOP: $1" >&2; exit 1; }
mode=${1:---plan}

case $mode in --plan|--apply|--undo) ;; *) fail "unknown option $mode";; esac
[ $mode = --plan ] || [ -n "$ROOT" ] || [ "$(id -u)" = 0 ] || fail "root needed for $mode"

if [ $mode = --undo ]; then
  [ -f "$CONF" ] || { echo "nothing to undo"; exit 0; }
  head -n 1 "$CONF" | grep -qxF "$TAG" || fail "$CONF was not written by this tool"
  rm -f "$CONF" && echo "removed $CONF"; echo "next: rebuild initramfs if it was rebuilt after --apply"; exit 0
fi

# Refuse when the block cannot work or could stop this machine from booting.
for m in usb_storage uas; do
  d=$(echo $m | tr _ -)
  grep -qsE "/($m|$d)\.ko" "$ROOT/lib/modules/$KREL/modules.builtin" && fail "$d is built into the kernel: only a kernel update or USBGuard/authorized_default helps"
done
for b in "$ROOT"/sys/block/*; do
  [ -e "$b" ] || continue
  case $(readlink -f "$b") in */usb[0-9]*/*)
    n=$(basename "$b")
    grep -qsE "^/dev/$n[0-9p]* " "$ROOT/proc/mounts" && fail "USB disk $n is mounted: this machine uses USB storage (boot or data). Update the kernel instead"
    [ -n "$(ls "$b"/holders "$b"/*/holders 2>/dev/null | grep -v ':$' | grep .)" ] && fail "USB disk $n is in use (LVM/LUKS/RAID). Update the kernel instead";;
  esac
done

echo "plan: write $CONF"
printf '%s\ninstall usb-storage /bin/false\ninstall uas /bin/false\n' "$TAG" | sed 's/^/  | /'
echo "effect: USB disks and card readers stop working; keyboards, mice and cameras are not affected"
[ -d "$ROOT/sys/module/usb_storage" ] && echo "note: usb_storage is loaded now; the block starts after a reboot"
echo "then (operator): rebuild initramfs (update-initramfs -u | dracut -f), reboot, run check.sh, update the kernel, harden.sh --undo"
echo "stronger option: USBGuard allow-list. Build the policy with current devices attached and test it with a second login before enabling, or keyboards can be locked out"
[ $mode = --apply ] || exit 0

[ -e "$CONF" ] && { head -n 1 "$CONF" | grep -qxF "$TAG" && { echo "already applied"; exit 0; }; fail "$CONF exists and is not ours"; }
mkdir -p "$(dirname "$CONF")" || fail "cannot create directory"
(umask 022; printf '%s\ninstall usb-storage /bin/false\ninstall uas /bin/false\n' "$TAG" > "$CONF") || fail "cannot write $CONF"
echo "applied"
