/* Freestanding Qualcomm PAS SMC call wrapper for OnePlus 12 STORAGE.
 * Uses tightly-scoped badged seL4_CapSMC capabilities minted by waffle_adsp_init().
 */
#include <sel4/sel4.h>
#include <stdint.h>

uint64_t waffle_pas_smc(uint32_t slot, uint32_t cont_slot,
                        uint64_t x0, uint64_t x1, uint64_t x2,
                        uint64_t x3, uint64_t x4, uint64_t x5,
                        uint64_t *out_x1, uint64_t *out_x2, uint64_t *out_x3) {
  seL4_CPtr cap = slot;
  seL4_ARM_SMCContext args = {
      .x0 = x0, .x1 = x1, .x2 = x2, .x3 = x3,
      .x4 = x4, .x5 = x5, .x6 = 0,  .x7 = 0,
  };
  seL4_ARM_SMCContext reply = {0};

  for (unsigned iter = 0; iter < 64; ++iter) {
    __asm__ volatile("dsb sy" ::: "memory");
    seL4_Error err = seL4_ARM_SMC_Call(cap, &args, &reply);
    if (err != seL4_NoError) {
      if (out_x1) *out_x1 = 0;
      if (out_x2) *out_x2 = 0;
      if (out_x3) *out_x3 = 0;
      return 0xdead000000000000ull | (uint64_t)err;
    }
    if (reply.x0 == 1ul) {
      /* QCOM_SCM_INTERRUPTED: resume using continuation cookie in x6. */
      cap = cont_slot;
      args.x0 = 1ul;
      args.x1 = x1;
      args.x2 = x2;
      args.x3 = x3;
      args.x4 = x4;
      args.x5 = x5;
      args.x6 = reply.x6;
      args.x7 = 0;
      continue;
    }
    if (out_x1) *out_x1 = reply.x1;
    if (out_x2) *out_x2 = reply.x2;
    if (out_x3) *out_x3 = reply.x3;
    return reply.x0;
  }

  if (out_x1) *out_x1 = reply.x1;
  if (out_x2) *out_x2 = reply.x2;
  if (out_x3) *out_x3 = reply.x3;
  return 0xdead00000000ffffull;
}
