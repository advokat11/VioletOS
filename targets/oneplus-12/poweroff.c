#include <sel4/sel4.h>

static void waffle_spin_10s(void) {
    seL4_Word start, now, hz;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(start));
    do { __asm__ volatile("mrs %0, cntvct_el0" : "=r"(now)); } while (now - start < hz * 10);
}

void waffle_power_off(void) {
    /* PSCI SYSTEM_OFF (0x84000008) through POWER's badged SMC cap (slot 14). */
    seL4_ARM_SMCContext args = { .x0 = 0x84000008ul };
    seL4_ARM_SMCContext reply = {0};
    __asm__ volatile("dsb sy" ::: "memory");
    seL4_ARM_SMC_Call(14, &args, &reply);
    waffle_spin_10s();
}

void waffle_reboot(void) {
    /* PSCI SYSTEM_RESET (0x84000009) through POWER's badged SMC cap (slot 16). */
    seL4_ARM_SMCContext args = { .x0 = 0x84000009ul };
    seL4_ARM_SMCContext reply = {0};
    __asm__ volatile("dsb sy" ::: "memory");
    seL4_ARM_SMC_Call(16, &args, &reply);
    waffle_spin_10s();
}
