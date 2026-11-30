#!/bin/bash
# 설치된 어플라이언스를 새 버전으로 올린다. 묶음을 푼 폴더에서: sudo bash deploy/upgrade.sh
set -euo pipefail
cd "$(dirname "$0")/.."; D=/opt/nsx-troubleshooter; B=$D/previous; NEW=$(cat VERSION); OLD=$(cat $D/VERSION 2>/dev/null || echo 1.0.0)
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하십시오"; exit 1; }
if ! cmp -s requirements.txt $D/requirements.txt; then echo "Python 패키지가 바뀐 버전입니다. 새 OVA로 배포하십시오"; exit 1; fi
echo "$OLD -> $NEW"; rm -rf $B; mkdir $B; cp -r $D/app $D/static $B/; echo "$OLD" > $B/VERSION
put() { rm -rf $D/app $D/static; cp -r "$1/app" "$1/static" $D/; cp "$1/VERSION" $D/VERSION; chown -R root:root $D/app $D/static $D/VERSION; chmod -R go-w,a+rX $D/app $D/static $D/VERSION; systemctl restart nsx-troubleshooter; }
ok() { for i in $(seq 1 20); do sleep 1; [ "$(curl -sk -m 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ] && return 0; done; return 1; }
put .; if ok; then echo "완료: $NEW"; else echo "새 버전이 시작되지 않아 $OLD 로 되돌립니다"; put $B; ok && echo "되돌림 완료"; exit 1; fi
