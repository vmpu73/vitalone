#!/bin/bash
# 업그레이드 묶음 생성: dist/nsx-troubleshooter-<버전>-upgrade.tgz
set -e; cd "$(dirname "$0")/.."; V=$(cat VERSION); T=$(mktemp -d); N=nsx-troubleshooter-$V; mkdir -p "$T/$N" dist; cp -r app static deploy VERSION requirements.txt README.md CHANGELOG.md "$T/$N/"
COPYFILE_DISABLE=1 tar --no-xattrs --exclude __pycache__ --exclude .DS_Store -czf dist/$N-upgrade.tgz -C "$T" $N; (cd dist; shasum -a 256 $N-upgrade.tgz > $N-upgrade.tgz.sha256); ls -la dist/$N-upgrade.tgz
