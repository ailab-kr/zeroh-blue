#!/bin/bash
# Runs check.sh/harden.sh against fake roots only.
H=$(cd "$(dirname "$0")" && pwd); T=$(mktemp -d); ok=0; bad=0
t() { if [ "$2" = "$3" ]; then ok=$((ok+1)); else bad=$((bad+1)); echo "FAIL $1: want $2 got $3"; fi; }
mk() { r=$T/$1; mkdir -p $r/lib/modules/$2 $r/etc/modprobe.d $r/sys/module $r/proc; : > $r/proc/mounts
       echo "kernel/drivers/usb/storage/usb-storage.ko.xz:" > $r/lib/modules/$2/modules.dep; echo "kernel/drivers/usb/storage/uas.ko.xz:" >> $r/lib/modules/$2/modules.dep; }
c() { ROOT=$T/$1 KREL=$2 sh $H/check.sh > $T/out 2>&1; echo $?; }
h() { ROOT=$T/$1 KREL=$2 sh $H/harden.sh $3 > $T/out 2>&1; echo $?; }
i=0
while read k want; do i=$((i+1)); mk v$i $k; t "ver $k" $want $(c v$i $k); done <<'E'
6.4.16 0
6.5.0 1
6.6.157 1
6.6.158 0
6.8.0-45-generic 1
6.12.22+bpo-amd64 1
6.12.111 1
6.12.112-amd64 0
6.18.53 1
6.18.58.1-microsoft-standard-WSL2 0
7.1.9 1
7.2.7 1
7.2.8 0
7.3.0 0
7.3.0-rc1 2
5.14.0-503.el9.x86_64 2
garbage 2
E
K=6.12.22+bpo-amd64
mk a $K; t plan 0 $(h a $K --plan); t plan-nochange 0 $(ls $T/a/etc/modprobe.d | wc -l)
t apply 0 $(h a $K --apply); t mitigated 0 $(c a $K); t again 0 $(h a $K --apply); t undo 0 $(h a $K --undo); t exposed-again 1 $(c a $K); t undo2 0 $(h a $K --undo)
mk b $K; printf 'blacklist usb-storage\nblacklist uas\n' > $T/b/etc/modprobe.d/x.conf; t blacklist-not-enough 1 $(c b $K)
mk cc $K; mkdir $T/cc/sys/module/usb_storage; h cc $K --apply >/dev/null; t loaded-still-exposed 1 $(c cc $K)
mk d $K; echo kernel/drivers/usb/storage/usb-storage.ko > $T/d/lib/modules/$K/modules.builtin; t builtin-refuse 1 $(h d $K --apply); t builtin-exposed 1 $(c d $K)
mk e $K; mkdir -p $T/e/dev/usb1/sdb/holders $T/e/sys/block; ln -s $T/e/dev/usb1/sdb $T/e/sys/block/sdb; echo "/dev/sdb1 / ext4 rw 0 0" > $T/e/proc/mounts; t usbroot-refuse 1 $(h e $K --apply); t usbroot-nochange 0 $(ls $T/e/etc/modprobe.d | wc -l)
mk f $K; mkdir -p $T/f/dev/usb1/sdb/holders/dm-0 $T/f/sys/block; ln -s $T/f/dev/usb1/sdb $T/f/sys/block/sdb; t luks-refuse 1 $(h f $K --apply)
mk g $K; mkdir -p $T/g/sys/bus/usb/devices/usb1; echo 0 > $T/g/sys/bus/usb/devices/usb1/authorized_default; t auth0 0 $(c g $K); mkdir $T/g/sys/bus/usb/devices/usb2; echo 1 > $T/g/sys/bus/usb/devices/usb2/authorized_default; t auth-mixed 1 $(c g $K)
mk j $K; echo mine > $T/j/etc/modprobe.d/usb2shell-cve-2026-98232.conf; t foreign-apply 1 $(h j $K --apply); t foreign-undo 1 $(h j $K --undo); t foreign-kept mine $(cat $T/j/etc/modprobe.d/*.conf)
mk k $K; mkdir -p $T/k/usr/share/doc/linux-image-$K; echo "- CVE-2026-98232" | gzip > $T/k/usr/share/doc/linux-image-$K/changelog.Debian.gz; t vendor 0 $(c k $K)
mk l $K; t badopt 1 $(h l $K --nope)
rm -rf "$T"; echo "pass $ok fail $bad"; [ $bad = 0 ]
