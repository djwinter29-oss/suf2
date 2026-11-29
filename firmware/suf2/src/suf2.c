/* SUF2 core: block classification, sessions and verification. */
#include "suf2/suf2.h"

#include <string.h>

#include "suf2/suf2_crypto.h"

static const char k_sign_domain[] = "SUF2-REGION-MANIFEST"; /* followed by 0x00 */
static const char k_aad_domain[] = "SUF2-PACKAGE-BLOCK-AEAD"; /* followed by 0x00 */
static const char k_kdf_info[] = "SUF2-PACKAGE-AEAD-v1";      /* no terminator */

/* P-256 group order minus one, and (n - 1) / 2, big-endian. */
static const uint8_t k_n_minus_1[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x50};
static const uint8_t k_half_n[32] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8};

#define ADDRESS_LIMIT 0x100000000ull

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static void wr32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

static bool equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= (uint8_t)(a[i] ^ b[i]);
    return acc == 0;
}

/* Big-endian compare of 32-byte integers: <0, 0, >0. */
static int cmp32(const uint8_t *a, const uint8_t *b)
{
    for (size_t i = 0; i < 32; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

const char *suf2_status_name(suf2_status_t status)
{
    switch (status) {
    case SUF2_OK: return "OK";
    case SUF2_E_BLOCK_FORMAT: return "BLOCK_FORMAT";
    case SUF2_E_BLOCK_BOUNDS: return "BLOCK_BOUNDS";
    case SUF2_E_PACKAGE_MISMATCH: return "PACKAGE_MISMATCH";
    case SUF2_E_CONFLICTING_DUPLICATE: return "CONFLICTING_DUPLICATE";
    case SUF2_E_BLOCK_COUNT: return "BLOCK_COUNT";
    case SUF2_E_PADDING: return "PADDING";
    case SUF2_E_SESSION_FAILED: return "SESSION_FAILED";
    case SUF2_E_COVERAGE: return "COVERAGE";
    case SUF2_E_MANIFEST_FORMAT: return "MANIFEST_FORMAT";
    case SUF2_E_POLICY_PRODUCT: return "POLICY_PRODUCT";
    case SUF2_E_POLICY_ADDRESS: return "POLICY_ADDRESS";
    case SUF2_E_POLICY_SIZE: return "POLICY_SIZE";
    case SUF2_E_POLICY_ENCRYPTION_REQUIRED: return "POLICY_ENCRYPTION_REQUIRED";
    case SUF2_E_POLICY_FAMILY: return "POLICY_FAMILY";
    case SUF2_E_UNKNOWN_KEY: return "UNKNOWN_KEY";
    case SUF2_E_SIGNATURE: return "SIGNATURE";
    case SUF2_E_NO_DECRYPTION_KEY: return "NO_DECRYPTION_KEY";
    case SUF2_E_PLAINTEXT_DIGEST: return "PLAINTEXT_DIGEST";
    case SUF2_E_CRYPTO_BACKEND: return "CRYPTO_BACKEND";
    case SUF2_E_GCM_TAG: return "GCM_TAG";
    case SUF2_E_STORAGE: return "STORAGE";
    case SUF2_E_ARGUMENT: return "ARGUMENT";
    }
    return "UNKNOWN";
}

/* ---- Hashing ----------------------------------------------------------- */

static suf2_status_t sha256(const uint8_t *a, uint32_t alen, const uint8_t *b, uint32_t blen,
                            uint8_t digest[SUF2_DIGEST_SIZE])
{
    suf2_sha256_t ctx;
    suf2_status_t st = suf2_sha256_start(&ctx);
    if (st != SUF2_OK) return st;
    st = suf2_sha256_update(&ctx, a, alen);
    if (st == SUF2_OK && blen) st = suf2_sha256_update(&ctx, b, blen);
    suf2_status_t fin = suf2_sha256_finish(&ctx, digest);
    return st != SUF2_OK ? st : fin;
}

suf2_status_t suf2_package_id(const uint8_t *manifest, uint32_t length, uint8_t id[16])
{
    uint8_t digest[SUF2_DIGEST_SIZE];
    if (!manifest || !id || !length) return SUF2_E_ARGUMENT;
    suf2_status_t st = sha256(manifest, length, NULL, 0, digest);
    if (st == SUF2_OK) memcpy(id, digest, 16);
    return st;
}

suf2_status_t suf2_hash_range(const suf2_reader_t *reader, uint32_t offset, uint32_t length,
                              uint8_t digest[SUF2_DIGEST_SIZE])
{
    uint8_t buf[256];
    suf2_sha256_t ctx;
    if (!reader || !reader->read || !digest || offset > UINT32_MAX - length) return SUF2_E_ARGUMENT;
    suf2_status_t st = suf2_sha256_start(&ctx);
    if (st != SUF2_OK) return st;
    for (uint32_t done = 0; done < length && st == SUF2_OK;) {
        uint32_t n = length - done < sizeof buf ? length - done : (uint32_t)sizeof buf;
        st = reader->read(reader->ctx, offset + done, buf, n);
        if (st != SUF2_OK) st = SUF2_E_STORAGE;
        else st = suf2_sha256_update(&ctx, buf, n);
        done += n;
    }
    suf2_status_t fin = suf2_sha256_finish(&ctx, digest);
    return st != SUF2_OK ? st : fin;
}

/* ---- Manifest ---------------------------------------------------------- */

static bool printable(uint8_t c)
{
    return c >= 0x20 && c <= 0x7e;
}

/* Printable ASCII, then zeros to the end of the field. */
static bool name_ok(const uint8_t *p, size_t size, bool terminated)
{
    size_t i = 0;
    while (i < size && printable(p[i])) i++;
    if (terminated && i == size) return false;
    return all_zero(p + i, size - i);
}

suf2_status_t suf2_manifest_parse(const uint8_t *m, uint32_t length, suf2_manifest_t *out)
{
    suf2_manifest_t info;
    if (!m) return SUF2_E_ARGUMENT;
    if (length < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || length > SUF2_MAX_MANIFEST_SIZE ||
        memcmp(m, "SUF2", 4) != 0)
        return SUF2_E_MANIFEST_FORMAT;
    uint32_t regions = rd32(m + 20);
    if (regions == 0 || regions > SUF2_MAX_REGIONS ||
        length != SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * regions)
        return SUF2_E_MANIFEST_FORMAT;
    if (!name_ok(m + 4, SUF2_PRODUCT_NAME_SIZE, false) || !name_ok(m + 32, SUF2_CREATOR_SIZE, true))
        return SUF2_E_MANIFEST_FORMAT;

    memset(&info, 0, sizeof info);
    memcpy(info.product_name, m + 4, SUF2_PRODUCT_NAME_SIZE);
    info.signing_key_id = rd32(m + 16);
    info.region_count = regions;
    info.timestamp = rd64(m + 24);
    info.security_version = rd32(m + 48);
    info.family_id = rd32(m + 52);
    info.length = length;

    uint64_t total = 0, previous_end = 0;
    for (uint32_t j = 0; j < regions; j++) {
        const uint8_t *e = m + SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE * j;
        uint32_t start = rd32(e), len = rd32(e + 4);
        uint64_t end = (uint64_t)start + len;
        /* Nonempty, in range, and strictly after the previous region (maximal). */
        if (len == 0 || end > ADDRESS_LIMIT || (j > 0 && start <= previous_end)) return SUF2_E_MANIFEST_FORMAT;
        info.regions[j].start = start;
        info.regions[j].length = len;
        memcpy(info.regions[j].digest, e + 8, SUF2_DIGEST_SIZE);
        total += len;
        previous_end = end;
    }
    if (total > UINT32_MAX) return SUF2_E_MANIFEST_FORMAT;
    info.included_length = (uint32_t)total;
    if (out) *out = info;
    return SUF2_OK;
}

static uint32_t policy_manifest_limit(const suf2_policy_t *p)
{
    return SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * p->max_regions;
}

static suf2_status_t check_policy_arguments(const suf2_policy_t *p)
{
    if (!p || !p->max_image_size || p->max_regions == 0 || p->max_regions > SUF2_MAX_REGIONS ||
        (p->key_count && !p->keys) || (p->master_key_count && !p->master_keys) ||
        (uint64_t)p->execution_base + p->max_image_size > ADDRESS_LIMIT)
        return SUF2_E_ARGUMENT;
    return SUF2_OK;
}

static suf2_status_t check_policy(const suf2_manifest_t *info, const suf2_policy_t *p)
{
    if (info->family_id != p->family_id) return SUF2_E_POLICY_FAMILY;
    if (memcmp(info->product_name, p->product_name, SUF2_PRODUCT_NAME_SIZE) != 0) return SUF2_E_POLICY_PRODUCT;
    if (info->length > policy_manifest_limit(p) || info->region_count > p->max_regions) return SUF2_E_POLICY_SIZE;
    uint64_t window_end = (uint64_t)p->execution_base + p->max_image_size;
    for (uint32_t j = 0; j < info->region_count; j++) {
        const suf2_region_t *r = &info->regions[j];
        if (r->start < p->execution_base || (uint64_t)r->start + r->length > window_end)
            return SUF2_E_POLICY_ADDRESS;
        if (p->region_alignment > 1 && (r->start - p->execution_base) % p->region_alignment)
            return SUF2_E_POLICY_ADDRESS;
    }
    return SUF2_OK;
}

static suf2_status_t check_signature(const uint8_t *m, uint32_t length, const suf2_manifest_t *info,
                                     const suf2_policy_t *p)
{
    const uint8_t *key = NULL;
    const uint8_t *sig = m + length - SUF2_SIGNATURE_SIZE;
    uint8_t hash[SUF2_DIGEST_SIZE];
    for (size_t i = 0; i < p->key_count; i++) {
        if (p->keys[i].id == info->signing_key_id) {
            key = p->keys[i].public_key;
            break;
        }
    }
    if (!key || info->signing_key_id == 0) return SUF2_E_UNKNOWN_KEY;
    /* 1 <= r <= n-1 and 1 <= s <= (n-1)/2 (section 7.1). */
    if (all_zero(sig, 32) || cmp32(sig, k_n_minus_1) > 0) return SUF2_E_SIGNATURE;
    if (all_zero(sig + 32, 32) || cmp32(sig + 32, k_half_n) > 0) return SUF2_E_SIGNATURE;
    /* Hash the signed message once; the backend takes the hash. */
    suf2_sha256_t ctx;
    suf2_status_t st = suf2_sha256_start(&ctx);
    if (st != SUF2_OK) return st;
    st = suf2_sha256_update(&ctx, (const uint8_t *)k_sign_domain, sizeof k_sign_domain);
    if (st == SUF2_OK) st = suf2_sha256_update(&ctx, m, length - SUF2_SIGNATURE_SIZE);
    suf2_status_t fin = suf2_sha256_finish(&ctx, hash);
    if (st != SUF2_OK) return st;
    if (fin != SUF2_OK) return fin;
    return suf2_p256_verify(key, hash, sig);
}

static suf2_status_t verify_manifest(const uint8_t *m, uint32_t length, const suf2_policy_t *p,
                                     suf2_manifest_t *info)
{
    suf2_status_t st = check_policy_arguments(p);
    if (st != SUF2_OK) return st;
    if (length > policy_manifest_limit(p)) return SUF2_E_POLICY_SIZE;
    st = suf2_manifest_parse(m, length, info);
    if (st == SUF2_OK) st = check_policy(info, p);
    if (st == SUF2_OK) st = check_signature(m, length, info, p);
    return st;
}

static suf2_status_t verify_regions(const suf2_manifest_t *info, const suf2_policy_t *p, const suf2_reader_t *image)
{
    uint8_t digest[SUF2_DIGEST_SIZE];
    for (uint32_t j = 0; j < info->region_count; j++) {
        const suf2_region_t *r = &info->regions[j];
        suf2_status_t st = suf2_hash_range(image, r->start - p->execution_base, r->length, digest);
        if (st != SUF2_OK) return st;
        if (!equal_ct(digest, r->digest, SUF2_DIGEST_SIZE)) return SUF2_E_PLAINTEXT_DIGEST;
    }
    return SUF2_OK;
}

suf2_status_t suf2_verify_stored(const uint8_t *m, uint32_t length, const suf2_policy_t *p,
                                 const suf2_reader_t *image, suf2_manifest_t *out)
{
    suf2_manifest_t info;
    if (!m || !p || !image || !image->read) return SUF2_E_ARGUMENT;
    suf2_status_t st = verify_manifest(m, length, p, &info);
    if (st == SUF2_OK) st = verify_regions(&info, p, image);
    if (st == SUF2_OK && out) *out = info;
    return st;
}

suf2_status_t suf2_verify_boot(const uint8_t *m, uint32_t length, const suf2_policy_t *p,
                               const suf2_reader_t *image, suf2_manifest_t *out)
{
    return suf2_verify_stored(m, length, p, image, out);
}

/* ---- Session ----------------------------------------------------------- */

static bool bit_get(const uint8_t *bits, uint32_t i)
{
    return (bits[i >> 3] >> (i & 7)) & 1u;
}

static void bit_set(uint8_t *bits, uint32_t i)
{
    bits[i >> 3] = (uint8_t)(bits[i >> 3] | (1u << (i & 7)));
}

suf2_status_t suf2_session_init(suf2_session_t *s, const suf2_session_config_t *cfg)
{
    if (!s || !cfg || !cfg->staging || !cfg->staging->write || !cfg->staging->read || !cfg->bitmap ||
        !cfg->fingerprints || !cfg->blocks || check_policy_arguments(cfg->policy) != SUF2_OK)
        return SUF2_E_ARGUMENT;
    uint32_t by_bitmap = cfg->bitmap_size > UINT32_MAX / 8u ? UINT32_MAX : cfg->bitmap_size * 8u;
    uint32_t by_fingerprints = cfg->fingerprints_size / SUF2_DIGEST_SIZE;
    uint32_t max_blocks = by_bitmap < by_fingerprints ? by_bitmap : by_fingerprints;
    if (max_blocks > cfg->blocks_capacity) max_blocks = cfg->blocks_capacity;
    if (max_blocks < 2) return SUF2_E_ARGUMENT;
    memset(s, 0, sizeof *s);
    s->cfg = *cfg;
    s->max_blocks = max_blocks;
    s->state = SUF2_STATE_IDLE;
    return SUF2_OK;
}

void suf2_session_reset(suf2_session_t *s)
{
    suf2_session_config_t cfg = s->cfg;
    uint32_t max_blocks = s->max_blocks;
    memset(s, 0, sizeof *s);
    s->cfg = cfg;
    s->max_blocks = max_blocks;
    s->state = SUF2_STATE_IDLE;
}

/* Section 7.2: K_pkg may go as soon as it is not needed; the markers stay. */
static void erase_key(suf2_session_t *s)
{
    memset(s->package_key, 0, sizeof s->package_key);
}

static suf2_sector_result_t fail(suf2_session_t *s, suf2_status_t cause, suf2_status_t *status)
{
    erase_key(s);
    s->state = SUF2_STATE_FAILED;
    s->error = cause;
    if (status) *status = cause;
    return SUF2_SECTOR_REJECTED;
}

typedef struct {
    uint32_t target, block_no, num_blocks, useful, key_id;
    const uint8_t *salt, *tag, *content;
    bool encrypted;
    suf2_block_type_t type;
} blk_t;

/* Checks that need neither a session nor a manifest (sections 3, 5, 8.1). */
static suf2_status_t check_block(const suf2_session_t *s, const uint8_t *b, blk_t *k)
{
    const suf2_policy_t *p = s->cfg.policy;
    if (rd32(b + 8) != SUF2_BLOCK_FLAGS) return SUF2_E_BLOCK_FORMAT;
    k->useful = rd32(b + 32);
    if (k->useful < 1 || k->useful > SUF2_MAX_CONTENT) return SUF2_E_BLOCK_FORMAT;
    if (rd32(b + 16) != 4u * ((SUF2_ENVELOPE_SIZE + k->useful + 3u) / 4u)) return SUF2_E_BLOCK_FORMAT;
    uint32_t flags = rd32(b + 36);
    if (flags < SUF2_TRANSPORT_IMAGE || flags > SUF2_TRANSPORT_MANIFEST_ENCRYPTED) return SUF2_E_BLOCK_FORMAT;
    k->encrypted = flags & 1u;
    k->type = (flags & 2u) ? SUF2_BLOCK_MANIFEST : SUF2_BLOCK_IMAGE;
    k->key_id = rd32(b + 40);
    k->salt = b + 44;
    k->tag = b + 60;
    k->content = b + SUF2_CONTENT_OFFSET;
    k->target = rd32(b + 12);
    k->block_no = rd32(b + 20);
    k->num_blocks = rd32(b + 24);
    if (!all_zero(k->content + k->useful, SUF2_BLOCK_SIZE - 4u - SUF2_CONTENT_OFFSET - k->useful))
        return SUF2_E_PADDING;
    if (k->encrypted) {
        if (k->key_id == 0) return SUF2_E_BLOCK_FORMAT;
    } else if (k->key_id != 0 || !all_zero(k->salt, SUF2_SALT_SIZE) || !all_zero(k->tag, SUF2_TAG_SIZE)) {
        return SUF2_E_BLOCK_FORMAT;
    }
    if (k->num_blocks < 2 || k->num_blocks > s->max_blocks || k->block_no >= k->num_blocks)
        return SUF2_E_BLOCK_BOUNDS;
    uint64_t end = (uint64_t)k->target + k->useful;
    if (k->type == SUF2_BLOCK_MANIFEST) {
        if (end > policy_manifest_limit(p)) return SUF2_E_BLOCK_BOUNDS;
    } else {
        if (end > ADDRESS_LIMIT) return SUF2_E_BLOCK_BOUNDS;
        if (k->target < p->execution_base || end > (uint64_t)p->execution_base + p->max_image_size)
            return SUF2_E_POLICY_ADDRESS;
        if (!k->encrypted && p->require_encryption) return SUF2_E_POLICY_ENCRYPTION_REQUIRED;
    }
    if (k->encrypted && p->master_key_count == 0) return SUF2_E_NO_DECRYPTION_KEY;
    return SUF2_OK;
}

/* Section 7.2: bind once, derive once, then authenticate and decrypt one block. */
static suf2_status_t decrypt_block(suf2_session_t *s, const uint8_t *b, const blk_t *k, uint8_t *plaintext)
{
    if (!s->key_bound) {
        const suf2_master_key_t *master = NULL;
        for (size_t i = 0; i < s->cfg.policy->master_key_count; i++) {
            if (s->cfg.policy->master_keys[i].id == k->key_id) {
                master = &s->cfg.policy->master_keys[i];
                break;
            }
        }
        if (!master) return SUF2_E_UNKNOWN_KEY;
        s->key_bound = true;
        s->master_key_id = k->key_id;
        memcpy(s->salt, k->salt, SUF2_SALT_SIZE);
        s->key_derived = true; /* set first: a failed derivation is never retried */
        suf2_status_t st = suf2_hkdf_sha256(s->salt, master->key, (const uint8_t *)k_kdf_info,
                                            (uint32_t)(sizeof k_kdf_info - 1u), s->package_key);
        if (st != SUF2_OK) return st;
    }
    if (!s->key_derived) return SUF2_E_CRYPTO_BACKEND;

    uint8_t aad[68], nonce[12] = {0}, output[SUF2_MAX_CONTENT + 16], tail[16];
    memcpy(aad, k_aad_domain, sizeof k_aad_domain);
    wr32(aad + 24, rd32(b + 28));
    wr32(aad + 28, rd32(b + 36));
    wr32(aad + 32, k->key_id);
    wr32(aad + 36, k->num_blocks);
    wr32(aad + 40, k->block_no);
    wr32(aad + 44, k->target);
    wr32(aad + 48, k->useful);
    memcpy(aad + 52, k->salt, SUF2_SALT_SIZE);
    wr32(nonce, k->block_no);

    suf2_gcm_t gcm;
    suf2_status_t st = suf2_gcm_start(&gcm, s->package_key, nonce, aad, sizeof aad);
    if (st != SUF2_OK) return st;
    uint32_t written = 0, final_written = 0;
    st = suf2_gcm_update(&gcm, k->content, k->useful, output, sizeof output, &written);
    if (st == SUF2_OK && written > k->useful) st = SUF2_E_CRYPTO_BACKEND;
    suf2_status_t finish = suf2_gcm_finish(&gcm, k->tag, tail, &final_written);
    if (st == SUF2_OK) st = finish;
    if (st == SUF2_OK && (final_written > sizeof tail || written + final_written != k->useful))
        st = SUF2_E_CRYPTO_BACKEND;
    if (st == SUF2_OK) {
        memcpy(plaintext, output, written);
        memcpy(plaintext + written, tail, final_written);
    }
    memset(output, 0, sizeof output);
    memset(tail, 0, sizeof tail);
    return st;
}

static bool manifest_range_free(const suf2_session_t *s, uint32_t offset, uint32_t len)
{
    for (uint32_t i = offset; i < offset + len; i++) {
        if (bit_get(s->manifest_cover, i)) return false;
    }
    return true;
}

/* Section 6.4: store the exact bytes and, once R is held, fix M within protected limits. */
static suf2_status_t accept_fragment(suf2_session_t *s, uint32_t offset, const uint8_t *data, uint32_t len)
{
    memcpy(s->manifest + offset, data, len);
    for (uint32_t i = offset; i < offset + len; i++) bit_set(s->manifest_cover, i);
    s->manifest_covered += len;
    if (s->manifest_length == 0 && bit_get(s->manifest_cover, 20) && bit_get(s->manifest_cover, 21) &&
        bit_get(s->manifest_cover, 22) && bit_get(s->manifest_cover, 23)) {
        uint32_t regions = rd32(s->manifest + 20);
        if (regions == 0 || regions > s->cfg.policy->max_regions) return SUF2_E_MANIFEST_FORMAT;
        s->manifest_length = SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * regions;
    }
    if (s->manifest_length) {
        for (uint32_t i = s->manifest_length; i < SUF2_MAX_MANIFEST_SIZE; i++) {
            if (bit_get(s->manifest_cover, i)) return SUF2_E_BLOCK_BOUNDS;
        }
    }
    return SUF2_OK;
}

suf2_sector_result_t suf2_session_write(suf2_session_t *s, const uint8_t b[SUF2_BLOCK_SIZE], suf2_status_t *status)
{
    blk_t k;
    uint8_t fingerprint[SUF2_DIGEST_SIZE];
    if (status) *status = SUF2_OK;
    if (!s || !b) {
        if (status) *status = SUF2_E_ARGUMENT;
        return SUF2_SECTOR_REJECTED;
    }
    /* Section 8.1 classification. */
    if (rd32(b) != SUF2_MAGIC_START0 || rd32(b + 4) != SUF2_MAGIC_START1 || rd32(b + 508) != SUF2_MAGIC_END)
        return SUF2_SECTOR_IGNORED;
    if (!(rd32(b + 8) & SUF2_UF2_FLAG_FAMILY_ID) || rd32(b + 28) != s->cfg.policy->family_id)
        return SUF2_SECTOR_IGNORED;
    if (s->state == SUF2_STATE_FAILED) {
        if (status) *status = SUF2_E_SESSION_FAILED;
        return SUF2_SECTOR_REJECTED;
    }
    /* A closed collection ignores new traffic without authenticating it. */
    if (s->state == SUF2_STATE_COMPLETE) return SUF2_SECTOR_IGNORED;

    suf2_status_t st = check_block(s, b, &k);
    if (st != SUF2_OK) return fail(s, st, status);

    if (s->state == SUF2_STATE_IDLE) {
        s->num_blocks = k.num_blocks;
        memset(s->cfg.bitmap, 0, (k.num_blocks + 7u) / 8u);
        s->state = SUF2_STATE_COLLECTING;
    } else if (k.num_blocks != s->num_blocks) {
        return fail(s, SUF2_E_PACKAGE_MISMATCH, status);
    }
    if (k.encrypted && s->key_bound &&
        (k.key_id != s->master_key_id || !equal_ct(k.salt, s->salt, SUF2_SALT_SIZE)))
        return fail(s, SUF2_E_PACKAGE_MISMATCH, status);

    st = sha256(b, SUF2_BLOCK_SIZE, NULL, 0, fingerprint);
    if (st != SUF2_OK) return fail(s, st, status);
    uint8_t *stored = s->cfg.fingerprints + (size_t)k.block_no * SUF2_DIGEST_SIZE;
    if (bit_get(s->cfg.bitmap, k.block_no)) {
        if (!equal_ct(fingerprint, stored, SUF2_DIGEST_SIZE)) return fail(s, SUF2_E_CONFLICTING_DUPLICATE, status);
        return SUF2_SECTOR_DUPLICATE;
    }

    /* Retention checks against what is already held. */
    if (k.type == SUF2_BLOCK_MANIFEST) {
        if (s->manifest_length && (uint64_t)k.target + k.useful > s->manifest_length)
            return fail(s, SUF2_E_BLOCK_BOUNDS, status);
        if (!manifest_range_free(s, k.target, k.useful)) return fail(s, SUF2_E_COVERAGE, status);
    } else if (s->image_bytes + k.useful > s->cfg.policy->max_image_size) {
        return fail(s, SUF2_E_POLICY_SIZE, status);
    }

    uint8_t plaintext[SUF2_MAX_CONTENT] = {0};
    const uint8_t *data = k.content;
    if (k.encrypted) {
        st = decrypt_block(s, b, &k, plaintext);
        data = plaintext;
    }
    if (st == SUF2_OK && k.type == SUF2_BLOCK_IMAGE) {
        const suf2_staging_t *stg = s->cfg.staging;
        if (!s->began) {
            s->began = true;
            if (stg->begin) st = stg->begin(stg->ctx);
        }
        if (st == SUF2_OK && stg->write(stg->ctx, k.target - s->cfg.policy->execution_base, data, k.useful) != SUF2_OK)
            st = SUF2_E_STORAGE;
    } else if (st == SUF2_OK) {
        st = accept_fragment(s, k.target, data, k.useful);
    }
    memset(plaintext, 0, sizeof plaintext);
    if (st != SUF2_OK) return fail(s, st, status);

    memcpy(stored, fingerprint, SUF2_DIGEST_SIZE);
    bit_set(s->cfg.bitmap, k.block_no);
    s->cfg.blocks[k.block_no] =
        (suf2_block_t){.target = k.target, .useful = (uint16_t)k.useful, .type = (uint8_t)k.type};
    if (k.type == SUF2_BLOCK_IMAGE) {
        s->image_blocks++;
        s->image_bytes += k.useful;
    } else {
        s->manifest_blocks++;
    }
    s->received++;
    if (s->received == s->num_blocks) {
        s->state = SUF2_STATE_COMPLETE;
        erase_key(s);
    }
    return SUF2_SECTOR_STAGED;
}

static suf2_status_t staged_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    const suf2_session_t *s = (const suf2_session_t *)ctx;
    return s->cfg.staging->read(s->cfg.staging->ctx, offset, buf, len);
}

suf2_reader_t suf2_session_staged_image(const suf2_session_t *s)
{
    suf2_reader_t r = {(void *)s, staged_read};
    return r;
}

/* ---- Candidate verification (section 9.1) ------------------------------ */

/*
 * Image blocks in blockNo order must tile the signed regions exactly: the first
 * starts at S_0, each follows the previous one without overlap and stays inside
 * one region, and every region ends exactly at its signed length.
 */
static suf2_status_t check_image_map(const suf2_session_t *s, const suf2_manifest_t *info)
{
    uint32_t j = 0;
    uint64_t cursor = info->regions[0].start;
    for (uint32_t b = 0; b < s->num_blocks; b++) {
        const suf2_block_t *d = &s->cfg.blocks[b];
        if (d->type != SUF2_BLOCK_IMAGE) continue;
        uint64_t end_j = (uint64_t)info->regions[j].start + info->regions[j].length;
        if (cursor == end_j) {
            if (++j == info->region_count) return SUF2_E_COVERAGE;
            cursor = info->regions[j].start;
            end_j = (uint64_t)info->regions[j].start + info->regions[j].length;
        }
        if (d->target != cursor || cursor + d->useful > end_j) return SUF2_E_COVERAGE;
        cursor += d->useful;
    }
    if (j + 1 != info->region_count || cursor != (uint64_t)info->regions[j].start + info->regions[j].length)
        return SUF2_E_COVERAGE;
    return SUF2_OK;
}

static suf2_status_t verify_candidate(const suf2_session_t *s, const suf2_policy_t *p)
{
    suf2_manifest_t info;
    if (s->manifest_blocks == 0 || s->image_blocks == 0) return SUF2_E_BLOCK_COUNT;
    if (s->manifest_length == 0 || s->manifest_covered != s->manifest_length) return SUF2_E_COVERAGE;
    suf2_status_t st = verify_manifest(s->manifest, s->manifest_length, p, &info);
    if (st != SUF2_OK) return st;
    /* F <= M <= 432 F and R <= N <= L <= 432 N, in wide arithmetic. */
    if (s->manifest_length < s->manifest_blocks ||
        s->manifest_length > (uint64_t)SUF2_MAX_CONTENT * s->manifest_blocks ||
        info.region_count > s->image_blocks || s->image_blocks > info.included_length ||
        info.included_length > (uint64_t)SUF2_MAX_CONTENT * s->image_blocks || s->image_bytes != info.included_length)
        return SUF2_E_BLOCK_COUNT;
    st = check_image_map(s, &info);
    if (st != SUF2_OK) return st;
    suf2_reader_t staged = suf2_session_staged_image(s);
    return verify_regions(&info, p, &staged);
}

suf2_status_t suf2_verify_candidate(suf2_session_t *s, const suf2_policy_t *p)
{
    if (!s || !p || s->state != SUF2_STATE_COMPLETE) return SUF2_E_ARGUMENT;
    suf2_status_t st = verify_candidate(s, p);
    if (st != SUF2_OK) {
        s->state = SUF2_STATE_FAILED;
        s->error = st;
    }
    return st;
}
