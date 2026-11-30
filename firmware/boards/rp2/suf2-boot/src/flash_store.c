#include "flash_store.h"

#include <string.h>

#include "hardware/flash.h"
#include "hardware/sync.h"
#include "pico/platform.h"
#include "suf2_board_config.h"

_Static_assert(FLASH_SECTOR_SIZE == BOOT_STORE_SECTOR_SIZE, "unsupported flash erase unit");
_Static_assert(FLASH_PAGE_SIZE == BOOT_STORE_PAGE_SIZE, "unsupported flash program unit");

static boot_store_t store;
boot_staging_t flash_staging;

static const uint8_t *xip(uint32_t offset)
{
    return (const uint8_t *)(XIP_BASE + offset);
}

static suf2_status_t read_flash(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (len > SUF2_FLASH_SIZE || offset > SUF2_FLASH_SIZE - len) return SUF2_E_STORAGE;
    memcpy(buf, xip(offset), len);
    return SUF2_OK;
}

static bool writable(uint32_t offset, uint32_t len)
{
    return offset >= SUF2_META_OFFSET && len <= SUF2_FLASH_SIZE && offset <= SUF2_FLASH_SIZE - len;
}

static suf2_status_t erase_flash(void *ctx, uint32_t offset, uint32_t len)
{
    (void)ctx;
    if (!writable(offset, len) || offset % FLASH_SECTOR_SIZE || len % FLASH_SECTOR_SIZE)
        return SUF2_E_STORAGE;
    uint32_t irq = save_and_disable_interrupts();
    flash_range_erase(offset, len);
    restore_interrupts(irq);
    return SUF2_OK;
}

static suf2_status_t program_flash(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (!writable(offset, len) || offset % FLASH_PAGE_SIZE || len % FLASH_PAGE_SIZE)
        return SUF2_E_STORAGE;
    uint32_t irq = save_and_disable_interrupts();
    flash_range_program(offset, data, len);
    restore_interrupts(irq);
    return memcmp(xip(offset), data, len) == 0 ? SUF2_OK : SUF2_E_STORAGE;
}

suf2_status_t flash_store_init(void)
{
    const boot_store_config_t cfg = {
        .flash_size = SUF2_FLASH_SIZE,
        .meta_offset = SUF2_META_OFFSET,
        .app_offset = SUF2_APP_OFFSET,
        .slot_size = SUF2_SLOT_SIZE,
        .read = read_flash, .erase = erase_flash, .program = program_flash,
    };
    suf2_status_t st = boot_store_init(&store, &cfg);
    if (st == SUF2_OK) flash_staging = boot_store_sink(&store);
    return st;
}

boot_reader_t flash_store_app_reader(void)
{
    return boot_store_app_reader(&store);
}

suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state)
{
    return boot_store_read_meta(&store, manifest, length, state);
}

suf2_status_t flash_store_commit(const uint8_t *manifest, uint32_t length, const boot_policy_t *policy,
                                 const boot_target_t *target)
{
    return boot_store_commit(&store, manifest, length, policy, target);
}

suf2_status_t flash_store_finish(boot_session_t *session)
{
    return boot_store_finish(&store, session);
}
