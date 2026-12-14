#!/usr/bin/env bash
# Cross-build on Linux with Go 1.26, Node.js 24, go-winres 0.3.3 and wixl.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/linux build/windows
if [[ "${WEB_BUILT:-0}" != 1 ]]; then
    (cd web && npm ci && npm run build)
fi
go mod verify
python3 scripts/verify_snapshot.py
go-winres make --arch amd64 --in packaging/windows/winres.json
python3 scripts/notices.py
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '-s -w' -o build/linux/netscope .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags '-s -w' -o build/windows/NetScope.exe .
build/linux/netscope --self-test
cp packaging/windows/{installer.wxs,netscope.ico} docs/NetScope-Quick-Start.pdf build/windows/
cp examples/{offline.pcap,snort3.ndjson,alerts.ndjson,indicator-check.ndjson,test-fingerprint.txt} build/windows/
python3 - <<'PY'
from pathlib import Path
for src,name in [('packaging/windows/start.txt','Getting started'),('docs/DATA-SOURCES.md','Data sources'),('THIRD_PARTY_NOTICES.txt','Third-party notices')]:
    text = Path(src).read_text(encoding='utf-8')
    Path('build/windows', name+'.txt').write_bytes(text.replace('\n','\r\n').encode('utf-8'))
PY
(cd build/windows && wixl -a x64 -o ../NetScope-Setup-x64.msi installer.wxs)
