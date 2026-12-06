#!/usr/bin/env bash
# Полный прогон этапа 10 (root): Wazuh на время замеров останавливается, после — запускается снова.
cd "$(dirname "$0")/../.."
OUT=${1:-bench-results}
WHAT=${*:2}; WHAT=${WHAT:-all}   # дозапуск части: run-all.sh bench-results e2 e3 e4 e5
W=$(systemctl is-active --quiet wazuh-manager && echo 1)
[[ -n $W ]] && systemctl stop wazuh-dashboard wazuh-manager filebeat wazuh-indexer
[[ $WHAT == all ]] && rm -rf "$OUT"
PYTHONPATH=src python3 tests/bench/bench.py $WHAT --reps 3 --out "$OUT" > /tmp/bench.log 2>&1
RC=$?
[[ -n $W ]] && systemctl start wazuh-indexer wazuh-manager filebeat wazuh-dashboard
echo "ГОТОВО код $RC" >> /tmp/bench.log
