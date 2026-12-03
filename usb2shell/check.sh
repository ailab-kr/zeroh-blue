#!/bin/sh
# usb2shell (CVE-2026-98232) exposure check. Read-only: changes nothing, sends nothing, probes no device.
# Exit: 0 not exposed, 1 exposed, 2 needs vendor confirmation.
# Testing: ROOT=<fake root> KREL=<kernel release>
ROOT=${ROOT:-}
KREL=${KREL:-$(uname -r)}

ver_state() { # -> fixed | vulnerable | old | unknown
  v=${1%%-*}; rest=${1#"$v"}
  a=$(echo "$v" | cut -d. -f1); b=$(echo "$v" | cut -d. -f2); c=$(echo "$v" | cut -d. -f3)
  b=${b%%[!0-9]*}; c=${c%%[!0-9]*}; c=${c:-0}
  case $a in ''|*[!0-9]*) echo unknown; return;; esac
  case $b in '') echo unknown; return;; esac
  case $rest in *-rc[0-9]*) echo unknown; return;; esac
  n=$((a * 1000 + b))
  if [ $n -lt 6005 ]; then echo old
  elif [ $n -ge 7003 ]; then echo fixed
  else
    case $n in 6006) m=158;; 6012) m=112;; 6018) m=54;; 7002) m=8;; *) echo vulnerable; return;; esac
    if [ "$c" -ge $m ]; then echo fixed; else echo vulnerable; fi
  fi
}

vendor_fix() { # package changelog of the RUNNING kernel mentions the CVE?
  for f in "$ROOT/usr/share/doc/linux-image-$KREL/changelog.Debian.gz" "$ROOT/usr/share/doc/linux-image-$KREL/changelog.gz"; do
    [ -r "$f" ] && gzip -dc "$f" 2>/dev/null | grep -q 'CVE-2026-98232' && return 0
  done
  [ -z "$ROOT" ] && command -v rpm >/dev/null 2>&1 &&
    rpm -q --changelog "kernel-core-$KREL" 2>/dev/null | grep -q 'CVE-2026-98232' && return 0
  return 1
}

drv_state() { # loaded | builtin | available | blocked | absent
  u=$(echo "$1" | tr - _); d=$(echo "$1" | tr _ -)
  M="$ROOT/lib/modules/$KREL"
  [ -d "$ROOT/sys/module/$u" ] && { echo loaded; return; }
  grep -qsE "/($u|$d)\.ko" "$M/modules.builtin" && { echo builtin; return; }
  # 'install <mod> /bin/false' stops loading; a plain 'blacklist' line only stops alias autoload and is not counted
  if cat "$ROOT"/etc/modprobe.d/*.conf "$ROOT"/run/modprobe.d/*.conf "$ROOT"/usr/lib/modprobe.d/*.conf "$ROOT"/lib/modprobe.d/*.conf 2>/dev/null |
     grep -qE "^[[:space:]]*install[[:space:]]+($u|$d)[[:space:]]+(/usr)?/bin/(false|true)"; then echo blocked; return; fi
  grep -qsE "/($u|$d)\.ko" "$M/modules.dep" && { echo available; return; }
  [ -d "$M" ] && { echo absent; return; }
  echo unknown
}

st=$(ver_state "$KREL"); vendor=no; vendor_fix && vendor=yes
us=$(drv_state usb-storage); ua=$(drv_state uas)
hubs=0; open=0
for f in "$ROOT"/sys/bus/usb/devices/usb*/authorized_default; do
  [ -r "$f" ] || continue
  hubs=$((hubs + 1)); [ "$(cat "$f")" = 0 ] || open=$((open + 1))
done
guard=no; [ -z "$ROOT" ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet usbguard 2>/dev/null && guard=yes

echo "kernel: $KREL ($st)   vendor changelog lists the CVE: $vendor"
echo "usb-storage: $us   uas: $ua"
echo "USB hubs: $hubs (accepting new devices: $open)   usbguard active: $guard"

reach=yes
case "$us/$ua" in blocked/blocked|absent/absent|blocked/absent|absent/blocked) reach=no;; esac
[ "$hubs" -gt 0 ] && [ "$open" -eq 0 ] && reach=no

if [ $st = fixed ] || [ $vendor = yes ]; then
  echo "RESULT: not exposed (fixed kernel)"; exit 0
fi
if [ $reach = no ]; then
  echo "RESULT: mitigated (kernel $st, USB storage path closed) - still update the kernel"; exit 0
fi
case $st in
  vulnerable) echo "RESULT: EXPOSED unless the vendor backported upstream 3d676e458fe0 - update the kernel or run harden.sh"; exit 1;;
  old) case $KREL in
         *.el[0-9]*|*.amzn*|*-generic|*-azure*|*-aws*|*-default) echo "RESULT: UNKNOWN - below 6.5, but vendor kernels may carry backported CDL code"; exit 2;;
       esac
       echo "RESULT: not exposed (kernel older than the affected code)"; exit 0;;
  *) echo "RESULT: UNKNOWN - confirm with the vendor"; exit 2;;
esac
