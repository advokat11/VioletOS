# VioletOS: OnePlus 12 (waffle, Qualcomm SM8650). Загрузочное ядро: Cortex-A520,
# у seL4 для него настройки Cortex-A55 (ARMv8.2, строка кеша 64 байта).
declare_platform(waffle KernelPlatformWaffle PLAT_WAFFLE KernelArchARM)
if(KernelPlatformWaffle)
    declare_seL4_arch(aarch64)
    set(KernelArmCortexA55 ON)
    set(KernelArchArmV8a ON)
    set(KernelArmGicV3 ON)
    config_set(KernelARMPlatform ARM_PLAT waffle)
    list(APPEND KernelDTSList "src/plat/waffle/board.dts")
    config_set(KernelEllisTimerGrant ELLIS_TIMER_GRANT ON)
    declare_default_headers(TIMER_FREQUENCY ${WAFFLE_TIMER_HZ} MAX_IRQ 1019 NUM_PPI 32
        TIMER drivers/timer/arm_generic.h INTERRUPT_CONTROLLER arch/machine/gic_v3.h)
endif()
add_sources(DEP "KernelPlatformWaffle" CFILES src/arch/arm/machine/gic_v3.c src/arch/arm/machine/l2c_nop.c)
