#!/usr/bin/env bash
# Временный запуск образа из RAM (fastboot boot, без прошивки) и расшифровка времени возврата.
# Код причины: см. violet_code() в sel4/violet-fb.c. Загрузка Android занимает 19-20 с.
set -u
img=${1:?boot.img}; ser=${2:?serial}; limit=${3:-90}
timeout 5 adb -s "$ser" reboot bootloader
for _ in $(seq 40); do timeout 3 fastboot devices | grep -q "$ser" && break; sleep 0.5; done
timeout 15 fastboot -s "$ser" boot "$img" || exit 1
s=$(date +%s%N)
while t=$(( ($(date +%s%N) - s) / 1000000 )); [ $t -lt $((limit * 1000)) ]; do
    if timeout 2 adb devices | grep -q "$ser.*device"; then
        echo "back in Android after $t ms, code ~ $(python3 -c "print(round(($t/1000-19.5-3)/2, 2))")"; exit 0
    fi
    sleep 0.3
done
echo "not back after $limit s"; exit 2
