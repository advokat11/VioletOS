#!/usr/bin/env bash
# Запуски подряд из RAM до первого сбоя: soak.sh boot.img serial N ожидаемое_время_мс
for i in $(seq "$3"); do
    until [ "$(timeout 5 adb -s "$2" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do sleep 1; done
    r=$("$(dirname "$0")/run_timed.sh" "$1" "$2" 150 2>&1 | tail -1)
    ms=$(grep -oE 'after [0-9]+ ms' <<<"$r" | grep -oE '[0-9]+')
    if [ -n "$ms" ] && [ "$ms" -lt $(($4 + 4000)) ] && [ "$ms" -gt $(($4 - 4000)) ]; then echo "run $i: OK ${ms} ms"; else echo "run $i: FAIL ${ms:-none} ms ($r)"; exit 1; fi
done
