id -u; uname -r; cat /etc/os-release | head -2
for c in docker podman bwrap unshare firejail systemd-run python3 uv; do printf "%s: " $c; command -v $c || echo none; done
docker info --format '{{.ServerVersion}} {{.SecurityOptions}}' 2>&1 | head -2
unshare -Urn sh -c 'echo userns-net ok; ip -o link 2>/dev/null | wc -l' 2>&1
free -g | head -2; df -h / | tail -1; systemctl is-system-running 2>/dev/null
cat /proc/sys/fs/binfmt_misc/WSLInterop* 2>/dev/null | head -1; mount | grep -c ' /mnt/c '
