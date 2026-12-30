exec 2>&1
r(){ echo "\$ $*"; "$@" > /tmp/o 2>/tmp/e; c=$?; echo "[exit $c, stdout $(wc -l </tmp/o) lines, stderr $(wc -l </tmp/e) lines]"; echo "-- stdout"; head -${N:-6} /tmp/o | cut -c1-200; echo "-- stderr"; tail -${N:-6} /tmp/e | cut -c1-200; echo; }
. /etc/os-release; echo "# $PRETTY_NAME"; dnf --version | head -2; readlink -f $(command -v dnf)
r dnf makecache
Q='%{name}|%{version}-%{release}|%{repoid}'
r dnf repoquery --qf "$Q" '*nginx*'
r dnf repoquery --qf "$Q\n" '*nginx*'
r dnf repoquery -q --latest-limit=1 --qf "$Q\n" '*nginx*'
r dnf repoquery -q -C --qf "$Q\n" '*zzznothing*'
r dnf repoquery -q --qf "$Q\n" '*tree*'
grep -c src /tmp/o
r dnf install -y tree
r dnf install -y tree
r dnf install -y zzz-no-such-package
r dnf install -y tree zzz-no-such-package
v=$(rpm -q --qf '%{version}-%{release}' tree); r dnf remove -y tree; r dnf install -y tree-$v; r dnf install -y tree-0.0.1
r dnf remove --assumeno tree
r dnf remove -y --noautoremove tree
r dnf remove -y tree
r dnf remove -y dnf
r dnf remove -y rpm
r dnf needs-restarting -r
r rpm -q tree
echo "# lock held by another dnf"
(dnf install -y gcc >/tmp/bg 2>&1; echo "[background exit $?]" >>/tmp/bg) & sleep 4
S=$SECONDS; N=8 r timeout 120 dnf install -y tree; echo "waited $((SECONDS-S)) s"; wait; tail -1 /tmp/bg
