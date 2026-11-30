/*
 * Host simulation of the RP2 loader's storage and USB drive code. It links
 * the real flash_store.c and msc_disk.c against a simulated NOR flash kept in
 * a file, so tests can run several "boots" and cut power at any flash
 * operation.
 *
 *   sim_loader --flash FILE --product NAME --family N --key ID:PUBHEX [--key ...]
 *              [--power-cut N] [--cut-style half|clean] COMMAND
 *
 * Commands:
 *   copy SUF2FILE   write the file through the USB write callback, the way a
 *                   host would; blocks are programmed as they arrive. When the
 *                   package completes, verify and commit like the loader does
 *   boot            what the loader does at reset: finish a commit or boot-verify
 *   disk IMAGE      save every sector of the virtual drive to IMAGE
 *
 * --power-cut N stops the Nth erase/program of a copy or resume and exits as if
 * power was lost: the operation is half done (half), or never started (clean). Output is one JSON object; "ops" counts the
 * erase and program operations performed.
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flash_store.h"
#include "loader.h"
#include "suf2_board_config.h"
#include "tusb.h"
#include "key_lookup.h"
#include "receiver.h"

#define APP_BASE (0x10000000u + SUF2_APP_OFFSET)
#define MAX_BLOCKS SUF2_MAX_PACKAGE_BLOCKS
#define MAX_KEYS 4

uint8_t sim_flash[SUF2_FLASH_SIZE];

static long power_cut = -1;
static long flash_ops;
static bool cut_clean; /* the cut operation changes nothing instead of finishing half */
static bool armed; /* count only a copy's or resume's flash operations */
static jmp_buf power_lost;
static boot_session_t session;
static uint8_t bitmap[BOOT_SESSION_BITMAP_BYTES(MAX_BLOCKS)];
static boot_block_t blocks[MAX_BLOCKS];
static boot_signing_key_t keys[MAX_KEYS];
static boot_policy_t policy = {.max_regions = SUF2_MAX_REGIONS};
static boot_test_keys_t key_config = {.keys = keys};
static boot_target_t target = {.execution_base = APP_BASE, .max_image_size = SUF2_MAX_IMAGE_SIZE,
                               .region_alignment = 4096};

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *key)
{
    return boot_key_public(&key_config, id, key);
}

suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *key)
{
    return boot_key_encryption(&key_config, id, salt, key);
}

static bool cut_next(void)
{
    return armed && power_cut >= 0 && flash_ops + 1 == power_cut;
}

static void count_op(void)
{
    if (!armed) return;
    if (++flash_ops == power_cut) longjmp(power_lost, 1);
}

void flash_range_erase(uint32_t offset, size_t count)
{
    if (cut_next() && !cut_clean) memset(sim_flash + offset, 0xff, count / 2);
    count_op();
    memset(sim_flash + offset, 0xff, count);
}

void flash_range_program(uint32_t offset, const uint8_t *data, size_t count)
{
    size_t n = cut_next() && !cut_clean ? count / 2 : 0;
    for (size_t i = 0; i < n; i++) sim_flash[offset + i] &= data[i];
    count_op();
    for (size_t i = 0; i < count; i++) sim_flash[offset + i] &= data[i]; /* NOR: only clears bits */
}

bool tud_msc_set_sense(uint8_t lun, uint8_t key, uint8_t asc, uint8_t ascq)
{
    (void)lun, (void)key, (void)asc, (void)ascq;
    return true;
}

void loader_on_sector(const uint8_t sector[512])
{
    (void)boot_session_write(&session, sector, NULL);
}

void loader_on_unmount(void) {}

size_t loader_info_text(char *buf, size_t size)
{
    return (size_t)snprintf(buf, size, "SUF2 loader simulation\r\n");
}

size_t loader_status_text(char *buf, size_t size)
{
    return (size_t)snprintf(buf, size, "Session state %d, %u of %u blocks\r\n", (int)session.state,
                            (unsigned)session.received, (unsigned)session.num_blocks);
}

static int hex_bytes(const char *s, uint8_t *out, size_t n)
{
    if (!s || strlen(s) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++)
        if (sscanf(s + 2 * i, "%2hhx", &out[i]) != 1) return -1;
    return 0;
}

static _Noreturn void usage(void)
{
    fprintf(stderr, "bad arguments; see the comment at the top of sim_loader.c\n");
    exit(2);
}

static void save_flash(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(sim_flash, 1, sizeof sim_flash, f) != sizeof sim_flash) exit(3);
    fclose(f);
}

static const char *meta_name(meta_state_t m)
{
    return m == META_COMMITTED ? "COMMITTED" : m == META_PENDING ? "PENDING" : "EMPTY";
}

static int cmd_copy(const char *path)
{
    static uint8_t file[4u << 20];
    FILE *f = fopen(path, "rb");
    if (!f) usage();
    size_t len = fread(file, 1, sizeof file, f);
    fclose(f);

    const boot_session_config_t cfg = {
        .staging = &flash_staging, .bitmap = bitmap, .bitmap_size = sizeof bitmap,
        .policy = &policy, .target = &target,
        .blocks = blocks, .blocks_capacity = MAX_BLOCKS,
    };
    if (boot_session_init(&session, &cfg) != SUF2_OK) return 3;
    if (setjmp(power_lost)) {
        printf("{\"result\":\"POWER_CUT\",\"ops\":%ld}\n", flash_ops);
        return 0;
    }
    armed = true;

    /* Like a host: FAT metadata, then clusters split across USB callbacks. */
    uint8_t meta[512];
    memset(meta, 0xA5, sizeof meta);
    tud_msc_write10_cb(0, 1, 0, meta, sizeof meta);
    for (size_t off = 0; off < len; off += 4096) {
        size_t n = len - off < 4096 ? len - off : 4096;
        uint32_t lba = (uint32_t)(1000 + off / 512);
        uint32_t first = n < 127 ? (uint32_t)n : 127;
        if (tud_msc_write10_cb(0, lba, 0, file + off, first) != (int32_t)first ||
            tud_msc_write10_cb(0, lba, first, file + off + first, (uint32_t)n - first) !=
                (int32_t)((uint32_t)n - first))
            return 3;
    }
    tud_msc_write10_cb(0, 65, 0, meta, sizeof meta);

    char report[160];
    int n = snprintf(report, sizeof report, "{\"state\":%d,\"error\":\"%s\"", (int)session.state,
                     suf2_status_name(session.error));
    if (session.state == BOOT_STATE_COMPLETE) {
        suf2_status_t st = flash_store_finish(&session);
        n += snprintf(report + n, sizeof report - n, ",\"verify\":\"%s\"",
                      session.verified ? "OK" : suf2_status_name(st));
        if (session.verified) {
            n += snprintf(report + n, sizeof report - n, ",\"commit\":\"%s\"", suf2_status_name(st));
        }
    }
    armed = false;
    printf("%s,\"ops\":%ld}\n", report, flash_ops);
    return 0;
}

static int cmd_boot(void)
{
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
    uint32_t length;
    meta_state_t m;
    suf2_status_t read_status = flash_store_read_meta(manifest, &length, &m);
    if (read_status != SUF2_OK) {
        printf("{\"read_meta\":\"%s\"}\n", suf2_status_name(read_status));
        return 0;
    }
    printf("{\"meta\":\"%s\"", meta_name(m));
    if (m == META_PENDING) {
        if (setjmp(power_lost)) {
            printf(",\"resume\":\"POWER_CUT\"}\n");
            return 0;
        }
        armed = true;
        suf2_status_t st = flash_store_commit(manifest, length, &policy, &target);
        armed = false;
        printf(",\"resume\":\"%s\"", suf2_status_name(st));
        read_status = flash_store_read_meta(manifest, &length, &m);
        if (read_status != SUF2_OK) {
            printf(",\"read_meta\":\"%s\"}\n", suf2_status_name(read_status));
            return 0;
        }
        printf(",\"meta_after\":\"%s\"", meta_name(m));
    }
    if (m == META_COMMITTED) {
        boot_reader_t app = flash_store_app_reader();
        printf(",\"boot\":\"%s\"", suf2_status_name(boot_verify_image(manifest, length, &policy, &target,
                                                                      &app, NULL)));
    }
    printf("}\n");
    return 0;
}

static int cmd_disk(const char *path)
{
    uint32_t count;
    uint16_t size;
    uint8_t sector[512];
    tud_msc_capacity_cb(0, &count, &size);
    FILE *f = fopen(path, "wb");
    if (!f) usage();
    for (uint32_t lba = 0; lba < count; lba++) {
        tud_msc_read10_cb(0, lba, 0, sector, sizeof sector);
        fwrite(sector, 1, sizeof sector, f);
    }
    fclose(f);
    printf("{\"sectors\":%u}\n", (unsigned)count);
    return 0;
}

int main(int argc, char **argv)
{
    const char *flash_path = NULL;
    int i = 1;
    for (; i + 1 < argc && argv[i][0] == '-'; i += 2) {
        const char *a = argv[i], *v = argv[i + 1];
        if (!strcmp(a, "--flash")) flash_path = v;
        else if (!strcmp(a, "--product")) {
            if (strlen(v) > SUF2_PRODUCT_NAME_SIZE) usage();
            memcpy(policy.product_name, v, strlen(v));
        } else if (!strcmp(a, "--family")) policy.family_id = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(a, "--power-cut")) power_cut = strtol(v, NULL, 0);
        else if (!strcmp(a, "--cut-style")) cut_clean = !strcmp(v, "clean");
        else if (!strcmp(a, "--key")) {
            char *colon;
            if (key_config.key_count == MAX_KEYS) usage();
            keys[key_config.key_count].id = (uint32_t)strtoul(v, &colon, 10);
            if (*colon != ':' || hex_bytes(colon + 1, keys[key_config.key_count].public_key, SUF2_PUBLIC_KEY_SIZE)) usage();
            key_config.key_count++;
        } else usage();
    }
    if (!flash_path || i >= argc) usage();

    memset(sim_flash, 0xff, sizeof sim_flash);
    FILE *f = fopen(flash_path, "rb");
    if (f) {
        if (fread(sim_flash, 1, sizeof sim_flash, f) != sizeof sim_flash) exit(3);
        fclose(f);
    }

    suf2_status_t init_status = boot_key_config_check(&key_config);
    if (init_status == SUF2_OK) init_status = flash_store_init();
    if (init_status == SUF2_OK) init_status = msc_disk_init();
    if (init_status != SUF2_OK) {
        fprintf(stderr, "storage initialization failed: %s\n", suf2_status_name(init_status));
        return 3;
    }
    int rc;
    if (!strcmp(argv[i], "copy") && i + 1 < argc) rc = cmd_copy(argv[i + 1]);
    else if (!strcmp(argv[i], "boot")) rc = cmd_boot();
    else if (!strcmp(argv[i], "disk") && i + 1 < argc) rc = cmd_disk(argv[i + 1]);
    else usage();
    save_flash(flash_path);
    return rc;
}
