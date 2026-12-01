/*
 * SUF2 loader for STM32H7 (NUCLEO-H753ZI).
 *
 * Blocks are authenticated and programmed into the application slot as they
 * arrive. When the package is complete the loader verifies the whole image,
 * then commits it. Boot: finish an interrupted commit if the journal says so,
 * otherwise boot-verify the installed application and jump to it. Anything
 * else (no application, failed verification, an update request from the
 * application, or the user button held at reset) starts update mode: a USB
 * drive on the user USB connector that accepts .suf2 files.
 */
#include <stdio.h>
#include <string.h>

#include "board.h"
#include "tusb.h"

#include "boot/app_handoff.h"
#include "storage/flash_store.h"
#include "usb/msc.h"
#include "update/image_verify.h"
#include "update/receiver.h"
#include "suf2_board_config.h"

#define APP_BASE (SUF2_FLASH_BASE + SUF2_APP_OFFSET)
#define PACKAGE_ID_SIZE 16u
#define FAILURE_QUIET_MS 1000u
#define REENUMERATE_MS 250u

#define MAX_BLOCKS SUF2_MAX_PACKAGE_BLOCKS

typedef enum {
    PHASE_WAITING,
    PHASE_RECEIVING,
    PHASE_COMMITTING,
    PHASE_FAILED,
} phase_t;

static const boot_policy_t policy = {
    .product_name = SUF2_PRODUCT_NAME_INIT,
    .family_id = SUF2_FAMILY_ID,
    .max_regions = SUF2_MAX_REGIONS,
    .require_encryption = false,
    .has_decryption_key = SUF2_HAS_DECRYPTION_KEY,
};
static const boot_target_t target = {
    .execution_base = APP_BASE,
    .max_image_size = SUF2_MAX_IMAGE_SIZE,
    .region_alignment = 0x20000u, /* one erase sector */
};

static boot_session_t session;
static uint8_t bitmap[BOOT_SESSION_BITMAP_BYTES(MAX_BLOCKS)];
static boot_block_t blocks[MAX_BLOCKS];
static phase_t phase = PHASE_WAITING;
static suf2_status_t last_error = SUF2_OK;
static const char *last_error_where = "";
static uint32_t last_write_ms;
static uint8_t installed_id[PACKAGE_ID_SIZE];
static meta_state_t boot_meta = META_EMPTY;
static const char *entry_reason = "";

static uint32_t now_ms(void)
{
    return board_millis();
}

uint32_t tusb_time_millis_api(void)
{
    return board_millis();
}

void OTG_FS_IRQHandler(void)
{
    tud_int_handler(0);
}

/* Records the most recent error; it stays on STATUS.TXT until the next one. */
static void note_error(const char *where, suf2_status_t st)
{
    last_error = st;
    last_error_where = where;
}

static void fail(const char *where, suf2_status_t st)
{
    note_error(where, st);
    phase = PHASE_FAILED;
}

static void session_restart(void)
{
    boot_session_reset(&session);
    phase = PHASE_WAITING;
}

static void __attribute__((noreturn)) reboot(void)
{
    board_reset();
}

static void __attribute__((noreturn)) halt(void)
{
    board_led(BOARD_LED_RED, true);
    for (;;) __WFI();
}

static bool try_boot_app(const uint8_t *manifest, uint32_t length)
{
    boot_reader_t app = flash_store_app_reader();
    suf2_status_t st = boot_verify_image(manifest, length, &policy, &target, &app, NULL);
    if (st != SUF2_OK) {
        note_error("boot check", st);
        return false;
    }
    uint32_t vtor = APP_BASE; /* the application BIN starts with its vector table */
    if (!boot_vector_table_ok(vtor, APP_BASE, APP_BASE + SUF2_SLOT_SIZE)) {
        note_error("boot check", SUF2_E_ARGUMENT);
        return false;
    }
    boot_jump(vtor);
}

void loader_on_sector(const uint8_t sector[512])
{
    suf2_status_t st = SUF2_OK;
    boot_sector_result_t r = boot_session_write(&session, sector, &st);
    if (r == BOOT_SECTOR_IGNORED) return;
    last_write_ms = now_ms();
    if (r == BOOT_SECTOR_STAGED && phase == PHASE_WAITING) phase = PHASE_RECEIVING;
    if (session.state == BOOT_STATE_FAILED && phase != PHASE_FAILED)
        fail("receive", session.error);
}

void loader_on_unmount(void)
{
    if (phase != PHASE_COMMITTING) session_restart();
}

static void hex(char *out, const uint8_t *in, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = 0;
}

size_t loader_info_text(char *buf, size_t size)
{
    int n = snprintf(buf, size,
                     "SUF2 loader %s for %s\r\n"
                     "Product: %.12s\r\n"
                     "Family ID: 0x%08lx\r\n"
                     "Application base: 0x%08lx\r\n"
                     "Largest image: %lu bytes\r\n"
                     "Encryption: %s\r\n"
                     "Trusted signing key ID: %lu\r\n%s",
                     SUF2_LOADER_VERSION, SUF2_BOARD_NAME,
                     (const char *)policy.product_name, (unsigned long)policy.family_id,
                     (unsigned long)target.execution_base, (unsigned long)target.max_image_size,
                     policy.has_decryption_key ? "AES-256-GCM packages accepted" : "no decryption keys, plaintext only",
                     (unsigned long)SUF2_SIGNING_KEY_ID,
                     SUF2_PRODUCTION ? "" : "DEVELOPMENT BUILD: not for production devices\r\n");
    return n < 0 ? size : (size_t)n;
}

size_t loader_status_text(char *buf, size_t size)
{
    size_t capacity = size < SUF2_BLOCK_SIZE ? size : SUF2_BLOCK_SIZE;
    char id[2 * PACKAGE_ID_SIZE + 1];
    int n;
    switch (phase) {
    case PHASE_WAITING:
        n = snprintf(buf, capacity, "Ready: copy a .suf2 file to this drive\r\n");
        break;
    case PHASE_RECEIVING:
        n = snprintf(buf, capacity, "Receiving: %lu of %lu blocks\r\n", (unsigned long)session.received,
                     (unsigned long)session.num_blocks);
        break;
    case PHASE_COMMITTING:
        n = snprintf(buf, capacity, "Verifying and committing\r\n");
        break;
    default:
        n = snprintf(buf, capacity, "Failed: copy the file again after the drive reappears\r\n");
        break;
    }
    if (n < 0 || (size_t)n >= capacity) return size;
    size_t used = (size_t)n;
    if (last_error != SUF2_OK) {
        n = snprintf(buf + used, capacity - used, "Last error: %s during %s\r\n", suf2_status_name(last_error),
                     last_error_where);
        if (n < 0 || (size_t)n >= capacity - used) return size;
        used += (size_t)n;
    }
    const char *installed = "none";
    if (boot_meta == META_COMMITTED) {
        hex(id, installed_id, PACKAGE_ID_SIZE);
        installed = id;
    }
    n = snprintf(buf + used, capacity - used, "Update mode reason: %s\r\nInstalled package: %s\r\n",
                 entry_reason, installed);
    if (n < 0 || (size_t)n >= capacity - used) return size;
    used += (size_t)n;
    memset(buf + used, ' ', capacity - 1 - used);
    buf[capacity - 1] = '\0';
    return capacity - 1;
}

/* Green: slow blink waiting, fast blink receiving. Red: one short flash per second after a failure. */
static void led_update(uint32_t t)
{
    bool failed = phase == PHASE_FAILED;
    bool green = phase == PHASE_RECEIVING ? (t / 64u) & 1u : (t / 512u) & 1u;
    board_led(BOARD_LED_GREEN, !failed && green);
    board_led(BOARD_LED_RED, failed && (t / 128u) % 8u < 2u);
}

/* USB2 OTG_FS on PA11/PA12 (CN13), clocked from HSI48 trimmed to USB SOF by CRS. */
static void usb_init(void)
{
    RCC->CR |= RCC_CR_HSI48ON;
    while (!(RCC->CR & RCC_CR_HSI48RDY)) {}
    RCC->D2CCIP2R |= RCC_D2CCIP2R_USBSEL;
    RCC->APB1HENR |= RCC_APB1HENR_CRSEN;
    (void)RCC->APB1HENR;
    CRS->CFGR = (CRS->CFGR & ~CRS_CFGR_SYNCSRC) | CRS_CFGR_SYNCSRC_1;
    CRS->CR |= CRS_CR_AUTOTRIMEN | CRS_CR_CEN;

    PWR->CR3 |= PWR_CR3_USB33DEN;
    while (!(PWR->CR3 & PWR_CR3_USB33RDY)) {}

    RCC->AHB4ENR |= RCC_AHB4ENR_GPIOAEN;
    (void)RCC->AHB4ENR;
    for (unsigned pin = 11; pin <= 12; pin++) {
        GPIOA->OSPEEDR |= 3u << (2 * pin);
        GPIOA->AFR[1] = (GPIOA->AFR[1] & ~(15u << (4 * (pin - 8)))) | (10u << (4 * (pin - 8)));
        GPIOA->MODER = (GPIOA->MODER & ~(3u << (2 * pin))) | (2u << (2 * pin));
    }
    GPIOA->MODER &= ~(3u << (2 * 9)); /* PA9: VBUS sense input */

    RCC->AHB1ENR |= RCC_AHB1ENR_USB2OTGFSEN;
    (void)RCC->AHB1ENR;
    USB_OTG_FS->GCCFG |= USB_OTG_GCCFG_VBDEN;
}

/* After a failure, wait for the host to go quiet, then present a fresh drive. */
static void reenumerate(void)
{
    tud_disconnect();
    uint32_t until = now_ms() + REENUMERATE_MS;
    while ((int32_t)(now_ms() - until) < 0) tud_task();
    session_restart();
    tud_connect();
}

static void update_mode(void)
{
    static const boot_session_config_t cfg = {
        .staging = &flash_staging,
        .bitmap = bitmap,
        .bitmap_size = sizeof bitmap,
        .policy = &policy,
        .target = &target,
        .blocks = blocks,
        .blocks_capacity = MAX_BLOCKS,
    };
    suf2_status_t st = boot_session_init(&session, &cfg);
    if (st == SUF2_OK) st = msc_disk_init();
    if (st != SUF2_OK) {
        note_error("startup", st);
        halt(); /* configuration bug: nothing safe to do */
    }
    usb_init();
    tusb_init();

    for (;;) {
        tud_task();
        uint32_t t = now_ms();
        led_update(t);

        if (session.state == BOOT_STATE_COMPLETE && phase != PHASE_FAILED) {
            tud_task(); /* let the host see the last write complete */
            phase = PHASE_COMMITTING;
            st = flash_store_finish(&session);
            if (st == SUF2_OK) reboot();
            if (!session.verified) {
                fail("verification", st);
                continue;
            }
            boot_session_abort(&session, st);
            fail("commit", st);
            last_write_ms = now_ms();
        }

        /* A failed session keeps dropping blocks until it is reset. */
        if (phase == PHASE_FAILED && t - last_write_ms > FAILURE_QUIET_MS) {
            reenumerate();
        }
    }
}

int main(void)
{
    static uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
    uint32_t manifest_length = 0;
    board_init();
    bool requested = board_take_update_request();
    bool button = SUF2_UPDATE_BUTTON && board_button_held(SUF2_UPDATE_BUTTON_DEBOUNCE_MS);

    suf2_status_t startup = flash_store_read_meta(manifest, &manifest_length, &boot_meta);
    if (startup != SUF2_OK) {
        note_error("storage startup", startup);
        if (startup == SUF2_E_ARGUMENT) halt();
        entry_reason = "installed metadata could not be read";
        update_mode();
        return 0;
    }
    if (boot_meta == META_PENDING) {
        /* Power was lost between journaling and commit. Finish it if the slot still verifies. */
        suf2_status_t st = flash_store_commit(manifest, manifest_length, &policy, &target);
        if (st == SUF2_OK) reboot();
        note_error("resume commit", st);
        entry_reason = "an interrupted commit could not be finished";
    } else if (boot_meta == META_COMMITTED) {
        boot_package_id(manifest, manifest_length, installed_id);
        if (requested) {
            entry_reason = "requested by the application";
        } else if (button) {
            entry_reason = "user button held at reset";
        } else if (!try_boot_app(manifest, manifest_length)) {
            entry_reason = "the installed application failed verification";
        }
    } else {
        entry_reason = "no application installed";
    }

    update_mode();
    return 0;
}
