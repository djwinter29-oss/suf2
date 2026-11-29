/*
 * SUF2 receiver and verifier core.
 *
 * Portable C99, no heap, no platform headers. The caller owns all memory and
 * provides storage callbacks. Implements the region-table draft in
 * docs/spec/suf2-specification.md.
 *
 * The receiver processes every block as it arrives: encrypted content is
 * authenticated before use, and image plaintext goes straight to the platform
 * staging callback. What staging means is the platform's choice. RP2 programs
 * the application slot at once (destructive recovery). ESP32-S3 fills a PSRAM
 * buffer and installs it only after the complete candidate verifies.
 * Nothing becomes eligible to run until suf2_verify_candidate and the
 * platform commit succeed, and boot verification repeats every check.
 */
#ifndef SUF2_SUF2_H
#define SUF2_SUF2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUF2_BLOCK_SIZE 512u
#define SUF2_DIGEST_SIZE 32u
#define SUF2_PUBLIC_KEY_SIZE 65u /* 0x04 || X || Y */
#define SUF2_SIGNATURE_SIZE 64u  /* r || s */
#define SUF2_AES_KEY_SIZE 32u
#define SUF2_SALT_SIZE 16u
#define SUF2_TAG_SIZE 16u
#define SUF2_PRODUCT_NAME_SIZE 12u
#define SUF2_CREATOR_SIZE 16u

/* Block layout (sections 3 and 5). */
#define SUF2_MAGIC_START0 0x32465553u /* "SUF2" */
#define SUF2_MAGIC_START1 0x9E5D5157u
#define SUF2_MAGIC_END 0x0AB16F30u
#define SUF2_UF2_FLAG_FAMILY_ID 0x00002000u
#define SUF2_BLOCK_FLAGS 0x00002001u
#define SUF2_ENVELOPE_SIZE 44u
#define SUF2_MAX_CONTENT 432u
#define SUF2_CONTENT_OFFSET (32u + SUF2_ENVELOPE_SIZE)

#define SUF2_TRANSPORT_IMAGE 8u
#define SUF2_TRANSPORT_IMAGE_ENCRYPTED 9u
#define SUF2_TRANSPORT_MANIFEST 10u
#define SUF2_TRANSPORT_MANIFEST_ENCRYPTED 11u

/* Manifest layout (section 6). */
#define SUF2_MANIFEST_HEADER_SIZE 56u
#define SUF2_REGION_ENTRY_SIZE 40u
#define SUF2_MANIFEST_FIXED_SIZE (SUF2_MANIFEST_HEADER_SIZE + SUF2_SIGNATURE_SIZE) /* 120 */

/* Largest region count this build can hold; a policy may accept fewer. */
#ifndef SUF2_MAX_REGIONS
#define SUF2_MAX_REGIONS 4u
#endif
#define SUF2_MAX_MANIFEST_SIZE (SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * SUF2_MAX_REGIONS)

/*
 * Status codes, grouped so a host can tell malformed input, policy rejection,
 * cryptographic failure and storage failure apart.
 */
typedef enum {
    SUF2_OK = 0,

    /* Block and session (sections 3-5, 8) */
    SUF2_E_BLOCK_FORMAT = 10,     /* outer flags, payloadSize, transport flags, placeholders */
    SUF2_E_BLOCK_BOUNDS,          /* numBlocks, blockNo, address or offset outside local limits */
    SUF2_E_PACKAGE_MISMATCH,      /* different numBlocks, master-key ID or salt */
    SUF2_E_CONFLICTING_DUPLICATE, /* same blockNo, different content */
    SUF2_E_BLOCK_COUNT,           /* manifest or image counts do not fit the signed table */
    SUF2_E_PADDING,               /* nonzero padding after the useful content */
    SUF2_E_SESSION_FAILED,        /* block dropped: session already failed */
    SUF2_E_COVERAGE,              /* manifest or image coverage is not exact */

    /* Manifest (section 6) */
    SUF2_E_MANIFEST_FORMAT = 30,  /* magic, names, region count, length or table order */

    /* Local policy (sections 8.1, 9.1, 9.3) */
    SUF2_E_POLICY_PRODUCT = 50,
    SUF2_E_POLICY_ADDRESS,
    SUF2_E_POLICY_SIZE,
    SUF2_E_POLICY_ENCRYPTION_REQUIRED,
    SUF2_E_POLICY_FAMILY,

    /* Cryptography (sections 7, 9) */
    SUF2_E_UNKNOWN_KEY = 70,      /* no provisioned key with this identifier */
    SUF2_E_SIGNATURE,             /* range check or ECDSA verification failed */
    SUF2_E_NO_DECRYPTION_KEY,     /* encrypted block but no master key provisioned */
    SUF2_E_PLAINTEXT_DIGEST,
    SUF2_E_CRYPTO_BACKEND,        /* library failure or invalid provisioned key */
    SUF2_E_GCM_TAG,

    /* Storage and API use */
    SUF2_E_STORAGE = 90,
    SUF2_E_ARGUMENT,
} suf2_status_t;

const char *suf2_status_name(suf2_status_t status);

/* ---- Manifest ---------------------------------------------------------- */

typedef struct {
    uint32_t start;
    uint32_t length;
    uint8_t digest[SUF2_DIGEST_SIZE];
} suf2_region_t;

typedef struct {
    uint8_t product_name[SUF2_PRODUCT_NAME_SIZE];
    uint32_t signing_key_id;
    uint32_t region_count;
    uint64_t timestamp;
    uint32_t security_version;
    uint32_t family_id;
    uint32_t length;           /* M, the serialized manifest length */
    uint32_t included_length;  /* L, the sum of all region lengths */
    suf2_region_t regions[SUF2_MAX_REGIONS];
} suf2_manifest_t;

/*
 * Section 6 structural rules for a complete manifest of exactly `length` bytes:
 * magic, name encodings, region count, M = 120 + 40 R, and a sorted, maximal,
 * nonempty region table whose ends fit u32. Does not check the signature or any
 * policy. Fills `out` (may be NULL) on success.
 */
suf2_status_t suf2_manifest_parse(const uint8_t *manifest, uint32_t length, suf2_manifest_t *out);

/* First 16 bytes of SHA-256 over the manifest; identifies the installed package. */
suf2_status_t suf2_package_id(const uint8_t *manifest, uint32_t length, uint8_t id[16]);

/* ---- Storage ----------------------------------------------------------- */

/*
 * Platform plaintext storage for the candidate image. Offsets are measured from
 * policy->execution_base. `begin` (optional) runs once before the first write of
 * a session so the platform can make the destination ineligible. `write` must
 * not return SUF2_OK unless the bytes were stored; `read` returns stored bytes.
 */
typedef struct {
    void *ctx;
    suf2_status_t (*begin)(void *ctx);
    suf2_status_t (*write)(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len);
    suf2_status_t (*read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);
} suf2_staging_t;

/* Read-only access to an image (staged or installed). */
typedef struct {
    void *ctx;
    suf2_status_t (*read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);
} suf2_reader_t;

/* ---- Policy ------------------------------------------------------------ */

typedef struct {
    uint32_t id;                              /* nonzero signing-key identifier */
    uint8_t public_key[SUF2_PUBLIC_KEY_SIZE]; /* uncompressed P-256 point */
} suf2_signing_key_t;

typedef struct {
    uint32_t id; /* nonzero master-key identifier */
    uint8_t key[SUF2_AES_KEY_SIZE]; /* K_master, only an HKDF input */
} suf2_master_key_t;

typedef struct {
    uint8_t product_name[SUF2_PRODUCT_NAME_SIZE]; /* fixed width, zero padded */
    uint32_t family_id;
    uint32_t execution_base;    /* region addresses are relative to this */
    uint32_t max_image_size;    /* regions must lie in [base, base + size) */
    uint32_t region_alignment;  /* region starts must be a multiple of this from base; 0 or 1 = any */
    uint32_t max_regions;       /* accepted region count, 1 to SUF2_MAX_REGIONS */
    bool require_encryption;    /* reject plaintext image blocks */
    const suf2_signing_key_t *keys;
    size_t key_count;
    const suf2_master_key_t *master_keys;
    size_t master_key_count;
} suf2_policy_t;

/* ---- Receiver session (section 8) -------------------------------------- */

typedef enum {
    SUF2_STATE_IDLE = 0,
    SUF2_STATE_COLLECTING,
    SUF2_STATE_COMPLETE,   /* every index received; collection is closed */
    SUF2_STATE_FAILED,
} suf2_state_t;

typedef enum {
    SUF2_SECTOR_IGNORED = 0,  /* not a SUF2 block for this family, or closed-session traffic */
    SUF2_SECTOR_STAGED,       /* new block processed */
    SUF2_SECTOR_DUPLICATE,    /* identical repeat, accepted without change */
    SUF2_SECTOR_REJECTED,     /* caused a failure, or was reported and dropped */
} suf2_sector_result_t;

typedef enum {
    SUF2_BLOCK_NONE = 0,
    SUF2_BLOCK_IMAGE,
    SUF2_BLOCK_MANIFEST,
} suf2_block_type_t;

/* What the session remembers about each received block (section 8.4). */
typedef struct {
    uint32_t target;  /* image address or manifest offset */
    uint16_t useful;
    uint8_t type;     /* suf2_block_type_t */
    uint8_t reserved;
} suf2_block_t;

typedef struct {
    const suf2_staging_t *staging;
    const suf2_policy_t *policy; /* protected local reception policy */
    uint8_t *bitmap;             /* caller-owned, one bit per block */
    uint32_t bitmap_size;        /* bytes */
    uint8_t *fingerprints;       /* SHA-256 of each complete original block */
    uint32_t fingerprints_size;  /* bytes */
    suf2_block_t *blocks;        /* one descriptor per block */
    uint32_t blocks_capacity;    /* entries */
} suf2_session_config_t;

typedef struct {
    suf2_session_config_t cfg;
    uint32_t max_blocks;
    suf2_state_t state;
    suf2_status_t error;         /* cause of the failure that ended the session */
    uint32_t num_blocks;         /* T */
    uint32_t received;
    uint32_t manifest_blocks;    /* F */
    uint32_t image_blocks;       /* N */
    uint64_t image_bytes;        /* sum of image useful lengths */
    bool began;                  /* the destination was made ineligible */

    /* Encryption context (section 7.2). */
    bool key_bound;              /* master-key ID and salt are fixed */
    bool key_derived;            /* K_pkg was derived; never derive again */
    uint32_t master_key_id;
    uint8_t salt[SUF2_SALT_SIZE];
    uint8_t package_key[SUF2_AES_KEY_SIZE];

    /* Provisional manifest (section 6.4). */
    uint32_t manifest_length;    /* M, zero until R is known */
    uint32_t manifest_covered;   /* unique manifest bytes held */
    uint8_t manifest_cover[(SUF2_MAX_MANIFEST_SIZE + 7u) / 8u];
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
} suf2_session_t;

suf2_status_t suf2_session_init(suf2_session_t *s, const suf2_session_config_t *cfg);

/* Local reset: discards any session and its key state (section 8.2). */
void suf2_session_reset(suf2_session_t *s);

/*
 * Offer one 512-byte sector. `status` (may be NULL) receives the reported
 * cause for rejected sectors. Once s->state is SUF2_STATE_COMPLETE the
 * candidate is frozen: call suf2_verify_candidate.
 */
suf2_sector_result_t suf2_session_write(suf2_session_t *s, const uint8_t sector[SUF2_BLOCK_SIZE],
                                        suf2_status_t *status);

/* Reader over the plaintext the session stored. */
suf2_reader_t suf2_session_staged_image(const suf2_session_t *s);

/* ---- Verification (section 9) ------------------------------------------ */

/*
 * Section 9.1 steps 1-3 on a complete session: exact manifest and image
 * coverage, signature, policy, then every region digest from stored plaintext.
 * On failure the session moves to SUF2_STATE_FAILED with the cause in s->error.
 * On success s->manifest holds the exact manifest to retain.
 */
suf2_status_t suf2_verify_candidate(suf2_session_t *s, const suf2_policy_t *policy);

/*
 * Manifest, policy, signature and region digests for a stored image, such as a
 * RAM candidate before installation. The manifest is untrusted and fully
 * re-checked. Offsets read through `image` are measured from execution_base.
 */
suf2_status_t suf2_verify_stored(const uint8_t *manifest, uint32_t length, const suf2_policy_t *policy,
                                 const suf2_reader_t *image, suf2_manifest_t *info);

/* Section 9.2: the same checks on the retained manifest and installed image. */
suf2_status_t suf2_verify_boot(const uint8_t *manifest, uint32_t length, const suf2_policy_t *policy,
                               const suf2_reader_t *image, suf2_manifest_t *info);

/* SHA-256 over `length` bytes read from `offset` through `reader`. */
suf2_status_t suf2_hash_range(const suf2_reader_t *reader, uint32_t offset, uint32_t length,
                              uint8_t digest[SUF2_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif

#endif
