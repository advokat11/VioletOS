#pragma once
/* OnePlus 12 (SM8650 / "waffle") supervisor helpers, parallel to fogona_supervisor.h.
 *
 * Keeps board-specific pool allocation, IRQ binding, and display/USB wiring out of
 * system/supervisor/supervisor.c. Included only when -DVIOLET_WAFFLE is defined.
 */

enum {
  WAFFLE_USB_GIC_IRQ = 165, /* DWC3 ssusb@a600000 GIC SPI 0x85 + 32 */
  WAFFLE_USB_SLOT_IRQ = 2,
  WAFFLE_USB_SLOT_NOTE = 3,
  WAFFLE_USB_IRQ_BADGE = 1u << 24,
  WAFFLE_DIAG_VA = 0x09080000u,
  WAFFLE_DIAG_USB_VA = 0x4912d000u,
  WAFFLE_DIAG_MAGIC = 0x57414644u, /* "WAFD" */
  WAFFLE_POWER_DIAG_VA = 0x09050000u,
  WAFFLE_POWER_DIAG_USB_VA = 0x4912e000u,
  WAFFLE_UFS_DIAG_VA = 0x0c104000u,
  WAFFLE_UFS_DIAG_USB_VA = 0x49126000u,
  WAFFLE_WLAN_DIAG_VA = 0x0c028000u,
  WAFFLE_WLAN_DIAG_USB_VA = 0x49127000u,
  WAFFLE_BT_DIAG_VA = 0x0c029000u,
  WAFFLE_BT_DIAG_USB_VA = 0x49125000u,
  WAFFLE_POWER_DIAG_RADIO_VA = 0x0c02a000u,
  WAFFLE_NET2_RADIO_VA = 0x0b000000u,
  WAFFLE_ADSP_DIAG_POWER_VA = 0x09052000u,
  WAFFLE_ADSP_CB41_POWER_VA = 0x09053000u,
  WAFFLE_ADSP_FASTRPC_POWER_VA = 0x09a00000u,
  WAFFLE_ADSP_DIAG_STORAGE_VA = 0x0c107000u,
  WAFFLE_ADSP_DIAG_USB_VA = 0x49123000u,
  WAFFLE_ADSP_IPCC_STORAGE_VA = 0x0c105000u,
  WAFFLE_ADSP_SMEM_STORAGE_VA = 0x0cc00000u,
  WAFFLE_AUDIO_CTRL_POWER_VA = 0x09054000u,
  WAFFLE_AUDIO_CB42_POWER_VA = 0x09055000u,
  WAFFLE_AUDIO_CTRL_AUDIO_VA = 0x09040000u,
  WAFFLE_AUDIO_PCM_AUDIO_VA = 0x09050000u,
  WAFFLE_AUDIO_DIAG_USB_VA = 0x49190000u,
  WAFFLE_DISPLAY_DIAG_USB_VA = 0x49191000u,
  WAFFLE_MPSS_DIAG_STORAGE_VA = 0x0c10a000u,
  WAFFLE_MPSS_DIAG_RADIO_VA = 0x0c02b000u,
  WAFFLE_MPSS_IPCC_RADIO_VA = 0x0c02c000u,
  WAFFLE_MPSS_SMEM_RADIO_VA = 0x0cc00000u,
  WAFFLE_MPSS_EFS_RADIO_VA = 0x11000000u,
  WAFFLE_MPSS_DIAG_USB_VA = 0x49192000u,
  WAFFLE_BEAM_OPEN_VA = 0x09804000u,
};

#ifdef WAFFLE_POWER
static seL4_CPtr waffle_power_diag_frame;
#endif

#ifdef WAFFLE_USB
static seL4_CPtr waffle_usb_irq_handler;
static volatile unsigned *waffle_diag;
static unsigned waffle_prev_fault[8];
#endif

/* 2.0 GiB Open Runtime app RAM pool in 6 naturally aligned power-of-two pieces
 * matching runtime/open/pages.rs BOARD_POOL_BITS_WAFFLE:
 *   0: 0x900000000 (256 MiB, 28)
 *   1: 0x910000000 (128 MiB, 27)
 *   2: 0x918000000 (128 MiB, 27)
 *   3: 0x920000000 (512 MiB, 29)
 *   4: 0x940000000 (512 MiB, 29)
 *   5: 0x960000000 (512 MiB, 29)
 * Strictly ascending above all other OnePlus 12 device untypeds. */
static const struct {
  seL4_Word pa;
  unsigned bits;
} waffle_pool[] = {
  {0x900000000ull, 28},
  {0x910000000ull, 27},
  {0x918000000ull, 27},
  {0x920000000ull, 29},
  {0x940000000ull, 29},
  {0x960000000ull, 29},
};

static inline void waffle_give_pool(void) {
  for (unsigned i = 0; i < sizeof(waffle_pool) / sizeof(*waffle_pool); i++)
    give_pm(PM_SLOT_POOL + i, device_untyped(waffle_pool[i].pa, waffle_pool[i].bits));
}

#ifdef WAFFLE_USB
/* Bind DWC3 GIC SPI 0x85 (INTID 165) to USB_DIAG's notification so usb_service.rs
 * blocks on IRQ instead of spinning in a poll loop. */
static inline void waffle_usb_irq(void) {
  if (!procs[USB_DIAG].task.pd) return;
  seL4_CPtr note = create(ram, seL4_NotificationObject);
  seL4_CPtr badged = next_slot++, irq = next_slot++;
  check(seL4_CNode_Mint(seL4_CapInitThreadCNode, badged, SEL4_DEPTH,
                        seL4_CapInitThreadCNode, note, SEL4_DEPTH,
                        seL4_AllRights, WAFFLE_USB_IRQ_BADGE));
#ifdef CONFIG_ENABLE_SMP_SUPPORT
  unsigned usb_core = service_core(SERVICE_CORE_STORAGE, (unsigned)boot->numNodes);
  seL4_Error err = seL4_IRQControl_GetTriggerCore(
      seL4_CapIRQControl, WAFFLE_USB_GIC_IRQ, 0,
      seL4_CapInitThreadCNode, irq, SEL4_DEPTH, usb_core);
#else
  seL4_Error err = seL4_IRQControl_GetTrigger(
      seL4_CapIRQControl, WAFFLE_USB_GIC_IRQ, 0,
      seL4_CapInitThreadCNode, irq, SEL4_DEPTH);
#endif
  if (!err) {
    waffle_usb_irq_handler = irq;
    if (!seL4_IRQHandler_SetNotification(irq, badged)) {
      check(seL4_CNode_Copy(procs[USB_DIAG].task.caps, WAFFLE_USB_SLOT_IRQ, CAP_BITS,
                            seL4_CapInitThreadCNode, irq, SEL4_DEPTH, seL4_AllRights));
      check(seL4_CNode_Copy(procs[USB_DIAG].task.caps, WAFFLE_USB_SLOT_NOTE, CAP_BITS,
                            seL4_CapInitThreadCNode, note, SEL4_DEPTH, seL4_CanRead));
    }
  }
}
#endif /* WAFFLE_USB */

#ifdef WAFFLE_POWER
static inline void waffle_power_diag_init(void) {
  if (!procs[POWER].task.pd) return;
  seL4_CPtr pframe = create(ram, seL4_ARM_SmallPageObject);
  waffle_power_diag_frame = pframe;
  map_shared(pframe, &procs[POWER].task, WAFFLE_POWER_DIAG_VA, seL4_AllRights);
  /* Mint badged seL4_CapSMC caps for PSCI SYSTEM_OFF (slot 14) and SYSTEM_RESET (slot 16). */
  check(seL4_CNode_Mint(procs[POWER].task.caps, 14, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x84000008ul));
  check(seL4_CNode_Mint(procs[POWER].task.caps, 16, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x84000009ul));
#ifdef WAFFLE_USB
  if (procs[USB_DIAG].task.pd)
    map_shared(pframe, &procs[USB_DIAG].task, WAFFLE_POWER_DIAG_USB_VA, seL4_CanRead);
#endif
}
#endif
#ifdef WAFFLE_UFS
static inline void waffle_ufs_diag_init(void) {
  if (!procs[STORAGE].task.pd) return;
  seL4_CPtr uframe = create(ram, seL4_ARM_SmallPageObject);
  map_shared(uframe, &procs[STORAGE].task, WAFFLE_UFS_DIAG_VA, seL4_AllRights);
#ifdef WAFFLE_USB
  if (procs[USB_DIAG].task.pd)
    map_shared(uframe, &procs[USB_DIAG].task, WAFFLE_UFS_DIAG_USB_VA, seL4_CanRead);
#endif
}
#endif
#ifdef WAFFLE_ADSP
static inline void waffle_adsp_init(void) {
  if (!procs[STORAGE].task.pd || !procs[POWER].task.pd) return;
  seL4_CPtr aframe = create(ram, seL4_ARM_SmallPageObject);
  map_shared(aframe, &procs[STORAGE].task, WAFFLE_ADSP_DIAG_STORAGE_VA, seL4_AllRights);
  map_shared(aframe, &procs[POWER].task, WAFFLE_ADSP_DIAG_POWER_VA, seL4_AllRights);
#ifdef WAFFLE_USB
  if (procs[USB_DIAG].task.pd)
    map_shared(aframe, &procs[USB_DIAG].task, WAFFLE_ADSP_DIAG_USB_VA, seL4_CanRead);
#endif
  /* Share uncached IPCC (4 KiB) and SMEM (2 MiB) frames from devices[] into STORAGE. */
  for (unsigned i = 0; i < sizeof(devices) / sizeof(*devices); i++) {
    struct device_page d = devices[i];
    if (d.pa == 0x00406000u) {
      seL4_CPtr copy = next_slot++;
      check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                            seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_AllRights));
      check(seL4_ARM_Page_Map(copy, procs[STORAGE].task.pd, WAFFLE_ADSP_IPCC_STORAGE_VA,
                              seL4_AllRights, seL4_ARM_ExecuteNever));
    } else if (d.pa == 0x150a9000u) {
      seL4_CPtr copy = next_slot++;
      check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                            seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_CanRead));
      check(seL4_ARM_Page_Map(copy, procs[POWER].task.pd, WAFFLE_ADSP_CB41_POWER_VA,
                              seL4_CanRead, seL4_ARM_ExecuteNever));
    } else if (d.pa == 0xb2a00000u) {
      for (unsigned k = 0; k < d.pieces; k++) {
        seL4_CPtr copy = next_slot++;
        check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                              seL4_CapInitThreadCNode, d.frame + k, SEL4_DEPTH, seL4_AllRights));
        check(seL4_ARM_Page_Map(copy, procs[POWER].task.pd,
                                WAFFLE_ADSP_FASTRPC_POWER_VA + ((seL4_Word)k << d.piece_bits),
                                seL4_AllRights, seL4_ARM_ExecuteNever));
      }
    } else if (d.pa == 0x81d00000u || d.pa == 0x81e00000u) {
      seL4_Word base_va = WAFFLE_ADSP_SMEM_STORAGE_VA + (d.pa - 0x81d00000u);
      for (unsigned k = 0; k < d.pieces; k++) {
        seL4_CPtr copy = next_slot++;
        check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                              seL4_CapInitThreadCNode, d.frame + k, SEL4_DEPTH, seL4_AllRights));
        check(seL4_ARM_Page_Map(copy, procs[STORAGE].task.pd,
                                base_va + ((seL4_Word)k << d.piece_bits),
                                seL4_AllRights, seL4_ARM_ExecuteNever));
      }
    }
  }
  /* Mint tightly-scoped badged seL4_CapSMC caps into STORAGE (CAP_BITS free slots 20..25). */
  check(seL4_CNode_Mint(procs[STORAGE].task.caps, 20, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0xc2000601ul)); /* SCM_INFO_FAST */
  check(seL4_CNode_Mint(procs[STORAGE].task.caps, 21, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x42000201ul)); /* SCM_PAS_INIT_IMAGE */
  check(seL4_CNode_Mint(procs[STORAGE].task.caps, 22, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x42000202ul)); /* SCM_PAS_MEM_SETUP */
  check(seL4_CNode_Mint(procs[STORAGE].task.caps, 23, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x42000205ul)); /* SCM_PAS_AUTH_AND_RESET */
  check(seL4_CNode_Mint(procs[STORAGE].task.caps, 24, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x00000001ul)); /* QCOM_SCM_INTERRUPTED continuation */
  check(seL4_CNode_Mint(procs[STORAGE].task.caps, 25, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x42000206ul)); /* SCM_PAS_SHUTDOWN */
}
#endif
#ifdef WAFFLE_MPSS
static inline void waffle_mpss_init(void) {
  if (!procs[STORAGE].task.pd) return;
  seL4_CPtr mframe = create(ram, seL4_ARM_SmallPageObject);
  map_shared(mframe, &procs[STORAGE].task, WAFFLE_MPSS_DIAG_STORAGE_VA, seL4_AllRights);
  if (procs[RADIO].task.pd)
    map_shared(mframe, &procs[RADIO].task, WAFFLE_MPSS_DIAG_RADIO_VA, seL4_AllRights);
#ifdef WAFFLE_USB
  if (procs[USB_DIAG].task.pd)
    map_shared(mframe, &procs[USB_DIAG].task, WAFFLE_MPSS_DIAG_USB_VA, seL4_CanRead);
#endif
  /* Mint badged seL4_CapSMC cap in STORAGE free slot 26 for QCOM_SCM_MP_ASSIGN. */
  check(seL4_CNode_Mint(procs[STORAGE].task.caps, 26, CAP_BITS,
                        seL4_CapInitThreadCNode, seL4_CapSMC, SEL4_DEPTH,
                        seL4_AllRights, 0x42000c16ul)); /* SCM_MP_ASSIGN */
  /* Share uncached IPCC (4 KiB) and SMEM (2 MiB) into RADIO for MPSS GLINK/QRTR. */
  if (procs[RADIO].task.pd) {
    for (unsigned i = 0; i < sizeof(devices) / sizeof(*devices); i++) {
      struct device_page d = devices[i];
      if (d.pa == 0x00406000u) {
        seL4_CPtr copy = next_slot++;
        check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                              seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_AllRights));
        check(seL4_ARM_Page_Map(copy, procs[RADIO].task.pd, WAFFLE_MPSS_IPCC_RADIO_VA,
                                seL4_AllRights, seL4_ARM_ExecuteNever));
      } else if (d.pa == 0x81d00000u || d.pa == 0x81e00000u) {
        seL4_Word base_va = WAFFLE_MPSS_SMEM_RADIO_VA + (d.pa - 0x81d00000u);
        for (unsigned k = 0; k < d.pieces; k++) {
          seL4_CPtr copy = next_slot++;
          check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                                seL4_CapInitThreadCNode, d.frame + k, SEL4_DEPTH, seL4_AllRights));
          check(seL4_ARM_Page_Map(copy, procs[RADIO].task.pd,
                                  base_va + ((seL4_Word)k << d.piece_bits),
                                  seL4_AllRights, seL4_ARM_ExecuteNever));
        }
      } else if (d.pa >= 0xb9000000u && d.pa < 0xba000000u) {
        seL4_Word va = WAFFLE_MPSS_EFS_RADIO_VA + (d.pa - 0xb9000000u);
        seL4_CPtr copy = next_slot++;
        check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                              seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_AllRights));
        check(seL4_ARM_Page_Map(copy, procs[RADIO].task.pd, va, seL4_AllRights,
                                seL4_ARM_PageCacheable | seL4_ARM_ExecuteNever));
      }
    }
  }
}
#endif
#ifdef WAFFLE_AUDIO
static inline void waffle_audio_init(void) {
  if (!procs[POWER].task.pd) return;
  seL4_CPtr cframe = create(ram, seL4_ARM_SmallPageObject);
  map_shared(cframe, &procs[POWER].task, WAFFLE_AUDIO_CTRL_POWER_VA, seL4_AllRights);
  if (procs[AUDIO].task.pd)
    map_shared(cframe, &procs[AUDIO].task, WAFFLE_AUDIO_CTRL_AUDIO_VA, seL4_AllRights);
#ifdef WAFFLE_USB
  if (procs[USB_DIAG].task.pd)
    map_shared(cframe, &procs[USB_DIAG].task, WAFFLE_AUDIO_DIAG_USB_VA, seL4_CanRead);
#endif
  /* Share existing device frames (CB42 RO, and 64 KiB PCM DMA ring at 0xb2a80000). */
  for (unsigned i = 0; i < sizeof(devices) / sizeof(*devices); i++) {
    struct device_page d = devices[i];
    if (d.pa == 0x150aa000u) {
      seL4_CPtr copy = next_slot++;
      check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                            seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_CanRead));
      check(seL4_ARM_Page_Map(copy, procs[POWER].task.pd, WAFFLE_AUDIO_CB42_POWER_VA,
                              seL4_CanRead, seL4_ARM_ExecuteNever));
    } else if (d.pa == 0xb2a00000u && procs[AUDIO].task.pd) {
      unsigned k_start = 0x80000u >> d.piece_bits;
      unsigned k_end = 0x90000u >> d.piece_bits;
      if (k_end <= d.pieces) {
        for (unsigned k = k_start; k < k_end; k++) {
          seL4_Word va = WAFFLE_AUDIO_PCM_AUDIO_VA + ((seL4_Word)(k - k_start) << d.piece_bits);
          ensure_table(&procs[AUDIO].task, va);
          seL4_CPtr copy = next_slot++;
          check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                                seL4_CapInitThreadCNode, d.frame + k, SEL4_DEPTH, seL4_AllRights));
          check(seL4_ARM_Page_Map(copy, procs[AUDIO].task.pd, va,
                                  seL4_AllRights, seL4_ARM_ExecuteNever));
        }
      }
    }
  }
}
#endif
#ifdef WAFFLE_WLAN
static inline void waffle_wlan_init(void) {
  if (!procs[RADIO].task.pd) return;
  seL4_CPtr wframe = create(ram, seL4_ARM_SmallPageObject);
  map_shared(wframe, &procs[RADIO].task, WAFFLE_WLAN_DIAG_VA, seL4_AllRights);
#ifdef WAFFLE_USB
  if (procs[USB_DIAG].task.pd)
    map_shared(wframe, &procs[USB_DIAG].task, WAFFLE_WLAN_DIAG_USB_VA, seL4_CanRead);
#endif
  /* Share apps-smmu GR0/GR1 (4 KiB uncached RW) and FW_STAGE (4x2 MiB cacheable RO)
   * already allocated for STORAGE in devices[] so seL4 never double-retypes them. */
  for (unsigned i = 0; i < sizeof(devices) / sizeof(*devices); i++) {
    struct device_page d = devices[i];
    if (d.pa == 0x15000000 || d.pa == 0x15001000) {
      seL4_Word va = d.pa == 0x15000000 ? 0x0c010000u : 0x0c011000u;
      seL4_CPtr copy = next_slot++;
      check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                            seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_AllRights));
      check(seL4_ARM_Page_Map(copy, procs[RADIO].task.pd, va, seL4_AllRights, seL4_ARM_ExecuteNever));
    } else if (d.pa >= 0xb2200000 && d.pa < 0xb2a00000) {
      seL4_Word va = 0x0c400000u + (d.pa - 0xb2200000u);
      seL4_CPtr copy = next_slot++;
      check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                            seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_CanRead));
      check(seL4_ARM_Page_Map(copy, procs[RADIO].task.pd, va, seL4_CanRead,
                              seL4_ARM_PageCacheable | seL4_ARM_ExecuteNever));
    }
  }
#ifdef WAFFLE_BT
  seL4_CPtr btframe = create(ram, seL4_ARM_SmallPageObject);
  map_shared(btframe, &procs[RADIO].task, WAFFLE_BT_DIAG_VA, seL4_AllRights);
#ifdef WAFFLE_USB
  if (procs[USB_DIAG].task.pd)
    map_shared(btframe, &procs[USB_DIAG].task, WAFFLE_BT_DIAG_USB_VA, seL4_CanRead);
#endif
  /* Share the two BT HCI1 pages (0x49270000..0x49272000) already mapped at
   * 0x09440000 in services/bluetooth into RADIO at 0x0b040000. */
  for (unsigned i = 0; i < sizeof(devices) / sizeof(*devices); i++) {
    struct device_page d = devices[i];
    if (d.pa == 0x49270000u || d.pa == 0x49271000u) {
      seL4_Word va = 0x0b040000u + (d.pa - 0x49270000u);
      map_shared(d.frame, &procs[RADIO].task, va, seL4_AllRights);
    }
  }
#endif
#ifdef WAFFLE_POWER
  if (waffle_power_diag_frame)
    map_shared(waffle_power_diag_frame, &procs[RADIO].task, WAFFLE_POWER_DIAG_RADIO_VA, seL4_CanRead);
#endif
  /* Share NET2 socket pages (0x09400000..0x094d0000, skipping BT HCI1 0x09440000..0x09443000)
   * with RADIO at 0x0b000000 so lwIP open_sockets_poll serves services/net directly. */
  for (unsigned i = 0; i < sizeof(devices) / sizeof(*devices); i++) {
    struct device_page d = devices[i];
    if (d.id == OPEN_RT && d.va >= 0x09400000u && d.va < 0x09400000u + NET_EXTENT &&
        !(d.va >= 0x09440000u && d.va < 0x09443000u)) {
      for (unsigned k = 0; k < d.pieces; k++) {
        seL4_Word va = WAFFLE_NET2_RADIO_VA + (d.va - 0x09400000u) + ((seL4_Word)k << d.piece_bits);
        map_shared(d.frame + k, &procs[RADIO].task, va, seL4_AllRights);
      }
    }
  }
}
#endif
#ifdef WAFFLE_BEAM
static inline void waffle_beam_init(void) {
  if (procs[DISPLAY].task.pd) {
    seL4_CPtr disp_status = create(ram, seL4_ARM_SmallPageObject);
    map_shared(disp_status, &procs[DISPLAY].task, 0x09811000u, seL4_AllRights);
#ifdef WAFFLE_USB
    if (procs[USB_DIAG].task.pd)
      map_shared(disp_status, &procs[USB_DIAG].task, WAFFLE_DISPLAY_DIAG_USB_VA, seL4_CanRead);
#endif
  }
  if (!procs[OPEN_RT].task.pd) return;
  for (unsigned i = 0; i < sizeof(devices) / sizeof(*devices); i++) {
    struct device_page d = devices[i];
    if (d.pa == 0x0ae36000u) {
      ensure_table(&procs[OPEN_RT].task, WAFFLE_BEAM_OPEN_VA);
      seL4_CPtr copy = next_slot++;
      check(seL4_CNode_Copy(seL4_CapInitThreadCNode, copy, SEL4_DEPTH,
                            seL4_CapInitThreadCNode, d.frame, SEL4_DEPTH, seL4_CanRead));
      check(seL4_ARM_Page_Map(copy, procs[OPEN_RT].task.pd, WAFFLE_BEAM_OPEN_VA,
                              seL4_CanRead, seL4_ARM_ExecuteNever));
      break;
    }
  }
}
#endif
#ifdef WAFFLE_USB
static inline void waffle_diag_init(void) {
  if (!procs[USB_DIAG].task.pd) return;
  seL4_CPtr frame = create(ram, seL4_ARM_SmallPageObject);
  map_shared(frame, &bootstrap, WAFFLE_DIAG_VA, seL4_AllRights);
  map_shared(frame, &procs[USB_DIAG].task, WAFFLE_DIAG_USB_VA, seL4_CanRead);
  waffle_diag = (volatile unsigned *)(unsigned long)WAFFLE_DIAG_VA;
  for (unsigned i = 0; i < 1024; i++) waffle_diag[i] = 0;
  waffle_diag[0] = WAFFLE_DIAG_MAGIC;
}

static inline void waffle_diag_save_fault(unsigned who, unsigned label,
                                          unsigned mr0, unsigned mr1,
                                          unsigned mr2, unsigned mr3,
                                          unsigned gen, unsigned now_ticks) {
  waffle_prev_fault[0] = who;
  waffle_prev_fault[1] = label;
  waffle_prev_fault[2] = mr0;
  waffle_prev_fault[3] = mr1;
  waffle_prev_fault[4] = mr2;
  waffle_prev_fault[5] = mr3;
  waffle_prev_fault[6] = gen;
  waffle_prev_fault[7] = now_ticks;
}

static inline void waffle_diag_update(unsigned gen, unsigned n_faults, unsigned r4,
                                      unsigned tk_on, unsigned now_ticks) {
  volatile unsigned *d = waffle_diag;
  if (!d) return;
  d[0] = WAFFLE_DIAG_MAGIC;
  d[1] = gen;
  d[2] = (unsigned)boot->numNodes;
  d[3] = n_faults;
  d[4] = r4;
  for (unsigned i = 0; i < 6; i++) d[5 + i] = last_fault[i];
  for (unsigned i = 0; i < 4; i++) d[11 + i] = open_setup[i];
  for (unsigned i = 0; i < 6; i++) d[15 + i] = open_fault[i];
  d[21] = procs[PROCMGR].task.cap_bits;
  d[22] = procs[OPEN_RT].task.cap_bits;
  d[23] = tk_on;
  d[24] = now_ticks;
  d[25] = ((volatile unsigned *)LANE_BASE)[1021];
  for (unsigned i = 0; i < 8; i++) {
    unsigned lane = TOUCH + i;
    if (lane <= PACKAGES)
      d[26 + i] = ((volatile unsigned *)(uintptr_t)(LANE_BASE + (lane - TOUCH) * PAGE))[1020];
    else
      d[26 + i] = 0;
  }
  if (procs[TOUCH].package) {
    volatile unsigned *ring = (volatile unsigned *)(unsigned long)TOUCH_RING_VA;
    for (unsigned i = 0; i < 4; i++) d[34 + i] = ring[i];
  }
  if (pm_status_view) {
    volatile unsigned *pm = (volatile unsigned *)PM_STATUS_VIEW;
    for (unsigned i = 0; i < 6; i++) d[38 + i] = pm[i];
  }
  for (unsigned i = 0; i < 8; i++) d[44 + i] = waffle_prev_fault[i];
  __sync_synchronize();
}
#endif
