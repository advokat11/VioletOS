#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "fastrpc_vfs.h"

_Static_assert(sizeof(struct fastrpc_vfs) == 9312, "fastrpc_vfs size mismatch with adsp.rs");
_Static_assert(offsetof(struct fastrpc_vfs, rev_calls) == 9200, "rev_calls offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, fopen_calls) == 9208, "fopen_calls offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, fopen_fail) == 9212, "fopen_fail offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, opendir_calls) == 9216, "opendir_calls offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, readdir_calls) == 9220, "readdir_calls offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, unhandled_calls) == 9244, "unhandled_calls offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, last_handle) == 9248, "last_handle offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, last_sc) == 9252, "last_sc offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, last_ret) == 9256, "last_ret offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, ram_count) == 9272, "ram_count offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, fail_reason) == 9276, "fail_reason offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, fail_sc) == 9280, "fail_sc offset mismatch");
_Static_assert(offsetof(struct fastrpc_vfs, fail_tail) == 9284, "fail_tail offset mismatch");

static uint32_t r32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void w32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t pack_in(uint8_t *buf, uint32_t pos, const void *data, uint32_t len)
{
    w32(buf + pos, len);
    pos += 4u;
    if (len) {
        pos = (pos + 7u) & ~7u;
        memcpy(buf + pos, data, len);
        pos += len;
    }
    return pos;
}

static uint32_t make_sc(uint32_t method, uint32_t nin, uint32_t nout)
{
    return (method << 24) | (nin << 16) | (nout << 8);
}

static uint32_t vfs_fopen(struct fastrpc_vfs *vfs, const char *path, const char *mode)
{
    uint8_t in[256], out[256];
    uint32_t p = 0, used = 0;
    uint32_t plen = (uint32_t)strlen(path) + 1u;
    uint32_t mlen = (uint32_t)strlen(mode) + 1u;
    uint32_t hdr[2] = { plen, mlen };
    p = pack_in(in, p, hdr, sizeof(hdr));
    p = pack_in(in, p, path, plen);
    p = pack_in(in, p, mode, mlen);
    w32(in + p, 4u); p += 4u;
    int rc = fastrpc_vfs_handle(vfs, FASTRPC_HANDLE_APPS_STD, make_sc(0u, 3u, 1u), in, p, out, sizeof(out), &used);
    assert(rc == 0);
    return r32(out + 8u);
}

static uint32_t vfs_fread(struct fastrpc_vfs *vfs, uint32_t sin, char *dst, uint32_t cap)
{
    uint8_t in[64], out[4096];
    uint32_t p = 0, used = 0;
    uint32_t args[2] = { sin, cap };
    p = pack_in(in, p, args, sizeof(args));
    w32(in + p, 8u); p += 4u;
    w32(in + p, cap); p += 4u;
    int rc = fastrpc_vfs_handle(vfs, FASTRPC_HANDLE_APPS_STD, make_sc(4u, 1u, 2u), in, p, out, sizeof(out), &used);
    assert(rc == 0);
    uint32_t got = r32(out + 8u);
    assert(got <= cap);
    memcpy(dst, out + 24u, got);
    return got;
}

static void vfs_fclose(struct fastrpc_vfs *vfs, uint32_t sin)
{
    uint8_t in[32], out[32];
    uint32_t p = 0, used = 0;
    p = pack_in(in, p, &sin, 4u);
    int rc = fastrpc_vfs_handle(vfs, FASTRPC_HANDLE_APPS_STD, make_sc(3u, 1u, 0u), in, p, out, sizeof(out), &used);
    assert(rc == 0);
}

static void vfs_fwrite_all(struct fastrpc_vfs *vfs, uint32_t sin, const char *src, uint32_t len)
{
    uint8_t in[512], out[64];
    uint32_t p = 0, used = 0;
    uint32_t hdr[2] = { sin, len };
    p = pack_in(in, p, hdr, sizeof(hdr));
    p = pack_in(in, p, src, len);
    w32(in + p, 8u); p += 4u;
    int rc = fastrpc_vfs_handle(vfs, FASTRPC_HANDLE_APPS_STD, make_sc(5u, 2u, 1u), in, p, out, sizeof(out), &used);
    assert(rc == 0);
    assert(r32(out + 8u) == len);
}

int main(void)
{
    static struct fastrpc_vfs vfs;
    static uint8_t arena[0x30000];
    fastrpc_vfs_init(&vfs, arena, sizeof(arena));

    /* 1. apps_remotectl open("apps_std") */
    uint8_t in[256], out[512];
    uint32_t p = 0, used = 0;
    uint32_t meta[2] = { 9u, 64u };
    p = pack_in(in, p, meta, sizeof(meta));
    p = pack_in(in, p, "apps_std", 9u);
    w32(in + p, 8u); p += 4u;
    w32(in + p, 64u); p += 4u;
    assert(fastrpc_vfs_handle(&vfs, FASTRPC_HANDLE_REMOTECTL, make_sc(0u, 2u, 2u), in, p, out, sizeof(out), &used) == 0);
    assert(r32(out + 8u) == FASTRPC_HANDLE_APPS_STD);
    assert(r32(out + 12u) == 0u);

    /* 2. Verify PJD110 soc0/soc_id == "557\n" and sns_reg_config */
    char buf[2048];
    uint32_t s = vfs_fopen(&vfs, "/sys/devices/soc0/soc_id", "r");
    assert(s > 0);
    uint32_t n = vfs_fread(&vfs, s, buf, 16u);
    assert(n == 4u && memcmp(buf, "557\n", 4) == 0);
    vfs_fclose(&vfs, s);

    s = vfs_fopen(&vfs, "/vendor/etc/sensors/sns_reg_config", "r");
    assert(s > 0);
    n = vfs_fread(&vfs, s, buf, 1024u);
    assert(n > 100u && strstr(buf, "version=3") != NULL && strstr(buf, "/odm/etc/sensor/config") != NULL);
    vfs_fclose(&vfs, s);

    /* 3. Verify ODM & vendor bmi26x JSON + json.lst */
    s = vfs_fopen(&vfs, "/odm/etc/sensor/config/lanai_mtp_bmi26x.json", "r");
    assert(s > 0);
    n = vfs_fread(&vfs, s, buf, 1024u);
    buf[n] = '\0';
    assert(n > 100u && strstr(buf, "bmi26x_0") != NULL && strstr(buf, "557") != NULL);
    vfs_fclose(&vfs, s);

    s = vfs_fopen(&vfs, "/vendor/etc/sensors/config/json.lst", "r");
    assert(s > 0);
    n = vfs_fread(&vfs, s, buf, 512u);
    buf[n] = '\0';
    assert(strstr(buf, "lanai_mtp_bmi26x.json") != NULL);
    vfs_fclose(&vfs, s);

    /* 4. Verify RAM file write/read roundtrip */
    s = vfs_fopen(&vfs, "/mnt/vendor/persist/sensors/registry/registry/test_item", "w");
    assert(s > 0);
    vfs_fwrite_all(&vfs, s, "hello-op12", 10u);
    vfs_fclose(&vfs, s);

    s = vfs_fopen(&vfs, "/mnt/vendor/persist/sensors/registry/registry/test_item", "r");
    assert(s > 0);
    n = vfs_fread(&vfs, s, buf, 32u);
    assert(n == 10u && memcmp(buf, "hello-op12", 10) == 0);
    vfs_fclose(&vfs, s);

    printf("oneplus-12 fastrpc_vfs: ok (rev=%u fopen=%u fail=%u ram=%u)\n",
           vfs.rev_calls, vfs.fopen_calls, vfs.fopen_fail, vfs.ram_count);
    return 0;
}
