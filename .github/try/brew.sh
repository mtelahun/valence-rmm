exec > /var/root/try/out.txt 2>&1
trap 'touch /var/root/try/done' EXIT
B=/opt/homebrew/bin/brew; [ -x $B ] || B=/usr/local/bin/brew
$B --prefix; echo "without HOME: exit $?"; export HOME=/var/root
P=$($B --prefix); O=$(stat -f %Su $P)
r(){ echo "\$ $*"; s=$SECONDS; "$@" >/tmp/o 2>/tmp/e </dev/null & p=$!; (sleep ${T:-600}; kill $p) 2>/dev/null & k=$!; disown $k; wait $p; c=$?; kill $k 2>/dev/null; echo "[exit $c, $((SECONDS-s)) s, stdout $(wc -l </tmp/o) lines, stderr $(wc -l </tmp/e) lines]"; echo "-- stdout"; head -${N:-12} /tmp/o | cut -c1-300; echo "-- stderr"; tail -${N:-12} /tmp/e | cut -c1-300; echo; }
id; sw_vers; uname -m; env | sort; echo "prefix $P owner $O"; ls -ld $P $B
r $B --version
r $B list
A="$B as-brew-user"
if [ "$O" = root ]; then
  r $A --version
  R=$(cd "$(dirname "$B")" && cd "$(dirname "$(readlink "$B")")/.." && pwd); ls -ld $R $P/Cellar $P/Caskroom $P/bin
  O=$(stat -f %Su $R); echo "repository $R owner $O: the rest runs with sudo -H -u $O"
  A="/usr/bin/sudo -H -u $O $B"
fi
export A
r $B help as-brew-user
r $A --version
r $A update
r $A outdated --json=v2
python3 -c 'import json;d=json.load(open("/tmp/o"));print("valid JSON:",{k:len(v) for k,v in d.items()});[print(k,json.dumps(v[0])) for k,v in d.items() if v]'
r $A search tree
N=4 r $A info --json=v2 tree rectangle
python3 -c 'import json;d=json.load(open("/tmp/o"));print("valid JSON:",[(f["name"],f["versions"]["stable"],f["tap"]) for f in d["formulae"]],[(c["token"],c["version"],c["tap"],c["auto_updates"]) for c in d["casks"]])'
N=4 r $A info --json=v2 tree zzz-no-such
r $A install tree
r $A install tree
r $A install zzz-no-such
r $A upgrade tree
r $A uninstall tree
r $A uninstall tree
U=$(python3 - <<'P'
import json,subprocess,os
d=json.loads(subprocess.run(os.environ['A'].split()+['outdated','--json=v2'],capture_output=True,text=True).stdout or '{}')
print((d.get('formulae') or [{}])[0].get('name',''))
P
)
[ -n "$U" ] && r $A upgrade "$U"
echo "### a cask without sudo"
r $A install --cask rectangle; ls -ld /Applications/Rectangle.app
r $A uninstall --cask rectangle
echo "### the lock: two at once"
($A install wget >/tmp/bg 2>&1; echo "[background exit $?]" >>/tmp/bg) & sleep 3
r $A install wget
r $A uninstall wget
wait %1 2>/dev/null; tail -3 /tmp/bg
r $A outdated --json=v2
echo "### a cask that needs sudo, owner may use sudo without a password"
r $A install --cask blackhole-2ch
r $A uninstall --cask blackhole-2ch
echo "### the same, owner may not"
mkdir /var/root/sudoers; grep -l NOPASSWD /etc/sudoers.d/* /etc/sudoers 2>/dev/null
cp -p /etc/sudoers /var/root/sudoers/main; sed -i '' '/NOPASSWD/d' /etc/sudoers
for f in $(grep -l NOPASSWD /etc/sudoers.d/* 2>/dev/null); do mv $f /var/root/sudoers/; echo "$f" >>/var/root/sudoers.list; done
visudo -c; su -m $O -c 'sudo -n true'; echo "owner sudo -n: exit $?"
T=300 r $A install --cask blackhole-2ch
T=300 r $A uninstall --cask blackhole-2ch
cp -p /var/root/sudoers/main /etc/sudoers
while read f; do mv /var/root/sudoers/$(basename $f) $f; done </var/root/sudoers.list
echo "### a prefix owned by root"
G=$(stat -f %Su $P); chown root $P; r $B as-brew-user outdated --json=v2; chown $G $P
echo END
