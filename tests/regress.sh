#!/usr/bin/env bash
# Итоговая регрессия на стенде (root): eBPF-тесты по одному файлу с таймаутом, затем сценарии netns 02–08.
cd "$(dirname "$0")/.."
RC=0
for f in tests/bpf/test_*.py; do
	timeout 600 env PYTHONPATH=src python3 -m pytest -q "$f" 2>&1 | tail -1 | sed "s|^|$f: |" || RC=1
done
tests/netns/run.sh 02-xdp 03-ct 04-rules 05-rbz 06-service 07-app 08-web 2>&1 | grep -E "^ *(✘|ИТОГ|==)|ОК|ошиб|служба" || true
echo "КОНЕЦ РЕГРЕССИИ"
