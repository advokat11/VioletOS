/* BearSSL HMAC-DRBG CSPRNG and build-epoch fallback for OnePlus 12 RADIO. */
#include <bearssl.h>
#include <stddef.h>
#include <stdint.h>

#ifndef WAFFLE_BUILD_EPOCH
#define WAFFLE_BUILD_EPOCH 1735330000u
#endif

const unsigned waffle_build_epoch = WAFFLE_BUILD_EPOCH;

static br_hmac_drbg_context waffle_rng;

static uint64_t read_cntvct(void) {
  uint64_t v;
  __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
  return v;
}

static void auto_seed(void) {
  uint8_t seed[32];
  uint64_t acc = 0x9e3779b97f4a7c15ull;
  for (size_t i = 0; i < sizeof(seed); ++i) {
    uint64_t t = read_cntvct();
    acc = (acc << 7) ^ (acc >> 3) ^ t ^ (uint64_t)(i * 0x45d9f3bu);
    seed[i] = (uint8_t)(acc ^ (acc >> 17) ^ (acc >> 31));
  }
  br_hmac_drbg_init(&waffle_rng, &br_sha256_vtable, seed, sizeof(seed));
  for (size_t i = 0; i < sizeof(seed); ++i)
    ((volatile uint8_t *)seed)[i] = 0;
}

void waffle_rng_init(const uint8_t *seed, size_t len) {
  if (!seed || len == 0) {
    auto_seed();
    return;
  }
  br_hmac_drbg_init(&waffle_rng, &br_sha256_vtable, seed, len);
}

void waffle_rng_mix(const uint8_t *seed, size_t len) {
  if (!seed || len == 0)
    return;
  if (!waffle_rng.vtable) {
    br_hmac_drbg_init(&waffle_rng, &br_sha256_vtable, seed, len);
    return;
  }
  br_hmac_drbg_update(&waffle_rng, seed, len);
}

int radio_random(uint8_t *out, size_t len) {
  if (!out)
    return -1;
  if (len == 0)
    return 0;
  if (!waffle_rng.vtable)
    auto_seed();
  br_hmac_drbg_generate(&waffle_rng, out, len);
  return 0;
}

int isxdigit(int c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

int tolower(int c) {
  return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}
