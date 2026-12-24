#!/bin/sh
# Запускает образ seL4 в QEMU virt и через $1 секунд снимает его «экран» в PNG.
cd "$(dirname "$0")/../../build/sel4/oneplus-12-qemu" || exit 1
rm -f fb.raw
(sleep "${1:-8}"; echo 'pmemsave 0x50000000 18247680 "fb.raw"'; sleep 1; echo 'info registers'; echo quit) |
  timeout 60 qemu-system-aarch64 -M virt,gic-version=3 -cpu cortex-a55 -m 2G -display none -serial file:serial.log \
    -monitor stdio -no-reboot -kernel Image > monitor.log 2>&1
tail -8 serial.log
python3 -c '
from PIL import Image
im=Image.frombytes("RGBA",(1440,3168),open("fb.raw","rb").read(),"raw","BGRA").convert("RGB")
im.resize((720,1584)).save("fb.png")'
