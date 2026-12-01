#!/bin/bash
# 설치된 어플라이언스를 새 버전으로 올린다. 묶음을 푼 폴더에서: sudo bash deploy/upgrade.sh
set -euo pipefail
cd "$(dirname "$0")/.."; D=/opt/nsx-troubleshooter; B=$D/previous; NEW=$(cat VERSION); OLD=$(cat $D/VERSION 2>/dev/null || echo 1.0.0)
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
if ! cmp -s requirements.txt $D/requirements.txt; then echo "Python packages changed in this version. Deploy the new OVA"; exit 1; fi
echo "$OLD -> $NEW"; rm -rf $B; mkdir $B; cp -r $D/app $D/static $B/; echo "$OLD" > $B/VERSION
put() { rm -rf $D/app $D/static; cp -r "$1/app" "$1/static" $D/; cp "$1/VERSION" $D/VERSION; chown -R root:root $D/app $D/static $D/VERSION; chmod -R go-w,a+rX $D/app $D/static $D/VERSION; systemctl restart nsx-troubleshooter; }
ok() { for i in $(seq 1 20); do sleep 1; [ "$(curl -sk -m 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ] && return 0; done; return 1; }
put .; if ok; then echo "Completed: $NEW"; else echo "The new version did not start. Rolling back to $OLD"; put $B; ok && echo "Rollback completed"; exit 1; fi
