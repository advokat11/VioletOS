#pragma once
// OnePlus 12: the QEMU board's 1 GiB (0x40000000-0x80000000) sits in the phone's free RAM,
// WAFFLE_SHIFT higher (build_violet.py). Pages that are real devices in QEMU (below
// 0x40000000: two UARTs, virtio) are plain RAM here that the loader leaves saying "nothing
// there"; they sit before 0x49000000, so device untypeds are still used in ascending order.
#define WAFFLE_PANEL 0xd5100000u
#define WAFFLE_PANEL_BYTES 0x1200000u
// Low-4GiB DMA window reserved for PCIe/WCN7850 SMMU (0xb0000000..0xb2000000),
// UFS CB=0 (0xb2000000..0xb2200000), and M4 FW staging (0xb2200000..0xb2a00000).
#define WAFFLE_DMA_PA 0xb0000000u
#define WAFFLE_DMA_BYTES 0x02b00000u
// Expanded 2.0 GiB Open Runtime app pool in high RAM (0x8c0000000..0xbfe5befff free).
#define WAFFLE_POOL_BASE 0x900000000ull
static inline seL4_Word board_pa(seL4_Word pa) {
    if(pa>=WAFFLE_POOL_BASE) return pa;
#ifdef WAFFLE_WLAN
    if(pa==0x00110000 || pa==0x00152000 || pa==0x0016b000 || pa==0x0016c000 ||
       (pa>=0x01c00000 && pa<0x01c08000) || pa==0x01ff1000 ||
       pa==0x150a8000 || pa==0x17a20000 ||
       (pa>=0x60000000 && pa<0x60600000) ||
       (pa>=0x81c60000 && pa<0x81c68000)) return pa; // GCC, PARF/PHY, TCSR, CB40, RSC, PCIe0, CMDDB
#endif
#ifdef WAFFLE_BT
    if(pa==0x0011e000 || pa==0x00123000 || pa==0x00898000) return pa; // GCC wrap2_s6/core, QUPv3 SE14 BT UART
#endif
#ifdef WAFFLE_BEAM
    if(pa==0x0ae36000 || pa==0x0ae94000) return pa; // MDSS INTF_1 (RO beam counter), DSI0 (DCS 0x51 brightness)
#endif
#ifdef WAFFLE_UFS
    if(pa==0x01d84000 || pa==0x15000000 || pa==0x15001000 || pa==0x15080000) return pa; // UFSHC, apps-smmu GR0/GR1/CB0
#endif
#ifdef WAFFLE_TOUCH
    if(pa>=0x0f100000 && pa<0x0f400000) return pa; // the phone's own TLMM
#endif
#if defined(WAFFLE_USB) && defined(WAFFLE_TOUCH)
    if(pa==0x00139000 || (pa>=0x0a600000 && pa<0x0a700000)) return pa; // GCC's USB page, the USB controller
#endif
#ifdef WAFFLE_POWER
    if((pa>=0x0c228000 && pa<0x0c22b000) || (pa>=0x0c400000 && pa<0x0c900000) ||
       (pa>=0x17d91000 && pa<0x17d95000)) return pa; // TSENS v2, SPMI v7, EPSS
#endif
#ifdef WAFFLE_ADSP
    if(pa==0x00406000 || pa==0x0c300000 || pa==0x150a9000 ||
       (pa>=0x81d00000 && pa<0x81f00000) ||
       (pa>=0x9de80000 && pa<0xa3180000)) return pa; // IPCC, AOSS QMP, CB41, SMEM, ADSP DTB + ADSP
#endif
#ifdef WAFFLE_MPSS
    if((pa>=0x8bc00000 && pa<0x99e00000) ||
       (pa>=0x9b000000 && pa<0x9b080000) ||
       (pa>=0xb8000000 && pa<0xb8400000) ||
       (pa>=0xb9000000 && pa<0xba000000)) return pa; // MPSS ELF, DTB, RMTFS DMA (4M), EFS RAM stage (16M)
#endif
#ifdef WAFFLE_AUDIO
    if(pa==0x150aa000) return pa; // apps-smmu CB42
#endif
    if(pa>=WAFFLE_DMA_PA && pa<WAFFLE_DMA_PA+WAFFLE_DMA_BYTES) return pa;
    if(pa>=WAFFLE_PANEL && pa<WAFFLE_PANEL+WAFFLE_PANEL_BYTES) return WAFFLE_PANEL_PA+(pa-WAFFLE_PANEL);
    if(pa<0x40000000)
        pa=0x48000000+(pa&0xfffff)+((pa>>24)==0x0a ? 0x100000 : 0);
    return pa+WAFFLE_SHIFT;
}
