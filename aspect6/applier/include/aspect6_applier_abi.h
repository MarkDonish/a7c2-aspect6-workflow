#ifndef A7C2_ASPECT6_APPLIER_ABI_H
#define A7C2_ASPECT6_APPLIER_ABI_H

#include <stddef.h>
#include <stdint.h>

#include "a7c2_guard_abi.h"

#define A6_AFD_MAGIC                    "A7AFD001"
#define A6_REQ_MAGIC                    "A7A6Q001"
#define A6_REQ_V2_MAGIC                 "A7A6Q002"
#define A6_RES_MAGIC                    "A7A6R001"
#define A6_ABI_VERSION                  1u
#define A6_ABI_VERSION_V2               2u
#define A6_NONCE_SIZE                   16u
#define A6_MAX_FILES                    128u
#define A6_AFD_MAX_BYTES                (512u * 1024u)
#define A6_ARD_MAX_BYTES                (512u * 1024u)
#define A6_REQ_SIZE                     240u
#define A6_REQ_V2_SIZE                  244u
#define A6_RES_SIZE                     228u

/* /tmp/jiritsu staging allowlist paths */
#define A6_PATH_SELF                    "/tmp/jiritsu/libJit.so"
#define A6_PATH_REQ                     "/tmp/jiritsu/a7c2_a6.req"
#define A6_PATH_AFD                     "/tmp/jiritsu/a7c2_a6.afd"
#define A6_PATH_ARD                     "/tmp/jiritsu/a7c2_a6.ard"
#define A6_PATH_FWD_ARD                 "/tmp/jiritsu/a7c2_a6.fard"
#define A6_PATH_RES_TMP                 "/tmp/jiritsu/a7c2_a6.tmp"
#define A6_PATH_RES                     "/tmp/jiritsu/a7c2_a6.res"

/* Camera paths */
#define A6_PATH_PRELOAD                 "/etc/ld.so.preload"
#define A6_PATH_JBUSY                   "/tmp/jbusy"
#define A6_PATH_USR_MNT                 "/usr"
#define A6_PATH_USR_BIN                 "/usr/bin"
#define A6_PATH_SETTING_MNT             "/setting"
#define A6_PATH_BOOTIN                  "/usr/bin/bootin.elf"
#define A6_PATH_BOOTIN_REAL             "/usr/bin/bootin.real.elf"

#define A6_PATH_GUARD_DIR               "/setting/a7c2_guard"
#define A6_PATH_ROLLBACK_DIR            "/setting/a7c2_guard/rollback"
#define A6_PATH_GUARD_STATE             "/setting/a7c2_guard/state"
#define A6_PATH_GUARD_STATE_TMP         "/setting/a7c2_guard/state.tmp"
#define A6_PATH_ROLLBACK_ARD            "/setting/a7c2_guard/rollback/rollback.ard1"
#define A6_PATH_ROLLBACK_ARD_TMP        "/setting/a7c2_guard/rollback/rollback.ard1.tmp"
#define A6_PATH_SETTING_FWD_ARD         "/setting/a7c2_guard/forward.ard1"
#define A6_PATH_SETTING_FWD_ARD_TMP     "/setting/a7c2_guard/forward.ard1.tmp"

#define A6_PATH_WBI_DROP                "/sys/power/image_drop"
#define A6_PATH_WBI_MODE                "/sys/power/image_mode"

#define A6_MIN_USR_FREE_BYTES           (256ULL * 1024ULL)
#define A6_MIN_SETTING_FREE_BYTES       (256ULL * 1024ULL)
#define A6_STAGE_MIN_SETTING_FREE_BYTES (512ULL * 1024ULL)

enum A6Operation {
    A6_OP_PRECHECK         = 0,
    A6_OP_APPLY_DELTA      = 1, /* Retired; the worker returns -EPERM. */
    A6_OP_STAGE_EARLY_BOOT = 2,
    A6_OP_STAGE_ROLLBACK   = 3,
};

enum A6RequestFlags {
    A6_REQ_FLAG_WBI_DROP              = 1u << 0,
    A6_REQ_FLAG_ALLOW_ALREADY_APPLIED = 1u << 1,
    A6_REQ_FLAG_ALLOW_MISSING_WBI     = 1u << 2,
};

/* Check the padded wire length without allowing uint32_t alignment wrap. */
static inline int a6_chunk_fits(uint64_t pos, uint32_t length, uint32_t total) {
    uint64_t padded = ((uint64_t)length + 3u) & ~UINT64_C(3);
    return length != 0 && pos <= total && padded <= total - pos;
}

static inline int a6_state_allows_request(const GuardState *state, uint32_t op, uint32_t flags) {
    if (state->boot_pending > 1u) return 0;
    int idle = state->boot_pending == 0u && !(state->flags & GUARD_FLAG_PENDING_FORWARD) &&
               (state->mode == GUARD_MODE_DISABLED || state->mode == GUARD_MODE_ROLLED_BACK);
    if (op == A6_OP_STAGE_ROLLBACK)
        return idle || state->mode == GUARD_MODE_FLASH_DELTA || state->mode == GUARD_MODE_RECOVERY_REQUIRED;
    if (op != A6_OP_PRECHECK && op != A6_OP_STAGE_EARLY_BOOT) return 0;
    /* Historical ROLLED_BACK records can conceal a failed recovery or one-shot rescue. */
    if (state->last_event == EVENT_ROLLBACK_FAILED || state->last_event == EVENT_FASTBOOT_RETRY_EXCEEDED ||
        (state->mode == GUARD_MODE_ROLLED_BACK && (state->last_event == EVENT_FASTBOOT_DOUBLE_CRASH ||
                                                   state->last_event == EVENT_FASTBOOT_RESCUE_TRIGGER))) return 0;
    return idle || (state->mode == GUARD_MODE_FLASH_DELTA && state->boot_pending == 0u &&
                    !(state->flags & GUARD_FLAG_PENDING_FORWARD) && (flags & A6_REQ_FLAG_ALLOW_ALREADY_APPLIED));
}

/* Called only after the existing v2 envelope and generation have been checked. */
static inline int a6_v2_state_allows_request(const AspectGuardState *state, uint32_t op, uint32_t flags) {
    if (op == A6_OP_STAGE_ROLLBACK) {
        return state && (state->phase == TX_COMMITTED || state->phase == TX_ROLLED_BACK ||
                         state->phase == TX_READY || state->phase == TX_TRIAL ||
                         state->phase == TX_RECOVERING || state->phase == TX_HOLD);
    }
    if (op != A6_OP_PRECHECK && op != A6_OP_STAGE_EARLY_BOOT) return 0;
    return !state || state->phase == TX_ROLLED_BACK ||
           (state->phase == TX_COMMITTED && (flags & A6_REQ_FLAG_ALLOW_ALREADY_APPLIED));
}

enum A6ResultFlags {
    A6_RES_FLAG_PRELOAD_ABSENT        = 1u << 0,
    A6_RES_FLAG_JBUSY_ABSENT          = 1u << 1,
    A6_RES_FLAG_USR_RO_INITIAL        = 1u << 2,
    A6_RES_FLAG_USR_RO_FINAL          = 1u << 3,
    A6_RES_FLAG_M3_GUARD_VERIFIED     = 1u << 4,
    A6_RES_FLAG_ROLLBACK_ARD_INSTALLED = 1u << 5,
    A6_RES_FLAG_STATE_ARMED           = 1u << 6,
    A6_RES_FLAG_WBI_DROPPED           = 1u << 7,
    A6_RES_FLAG_REMNT_RO_EBUSY        = 1u << 8,
    A6_RES_FLAG_ALL_FILES_VERIFIED    = 1u << 9,
    A6_RES_FLAG_FORWARD_ARD_INSTALLED = 1u << 10,
};

/* 32 bytes, packed little-endian: <8sHHIIIII */
typedef struct __attribute__((packed)) AfdHeader {
    uint8_t  magic[8];
    uint16_t version;
    uint16_t flags;
    uint32_t file_count;
    uint32_t total_bytes;
    uint32_t reserved[2];
    uint32_t payload_crc32;
} AfdHeader;

/* 88 bytes, packed little-endian: <HHIQQ32s32s */
typedef struct __attribute__((packed)) AfdFileHeader {
    uint16_t path_len;
    uint16_t chunk_count;
    uint32_t entry_flags;
    uint64_t expected_before_size;
    uint64_t target_after_size;
    uint8_t  expected_before_sha256[32];
    uint8_t  expected_after_sha256[32];
} AfdFileHeader;

/* 16 bytes, packed little-endian: <QII */
typedef struct __attribute__((packed)) AfdChunkHeader {
    uint64_t offset;
    uint32_t length;
    uint32_t reserved;
} AfdChunkHeader;

/* 240 bytes, packed little-endian: <8sIII16s32s32s64sI32sI32sI */
typedef struct __attribute__((packed)) A6WorkerRequest {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t op;
    uint32_t flags;
    uint8_t  nonce[16];
    uint8_t  expected_stock_bootin_sha256[32];
    uint8_t  expected_shim_sha256[32];
    uint8_t  armed_state_payload[64];
    uint32_t ard_size;
    uint8_t  ard_sha256[32];
    uint32_t afd_size;
    uint8_t  afd_sha256[32];
    uint32_t crc32;
} A6WorkerRequest;

/* 244 bytes, packed little-endian: <8sIII16s32s32s68sI32sI32sI */
typedef struct __attribute__((packed)) A6WorkerRequestV2 {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t op;
    uint32_t flags;
    uint8_t  nonce[16];
    uint8_t  expected_stock_bootin_sha256[32];
    uint8_t  expected_shim_sha256[32];
    uint8_t  armed_state_payload[68];
    uint32_t ard_size;
    uint8_t  ard_sha256[32];
    uint32_t afd_size;
    uint8_t  afd_sha256[32];
    uint32_t crc32;
} A6WorkerRequestV2;

/* 228 bytes, packed little-endian: <8sIIiiiqiiII16sQQIIIIiii32s32s32s8s8sI */
typedef struct __attribute__((packed)) A6WorkerResult {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t op;
    int32_t  status_rc;
    int32_t  step_failed;
    int32_t  failed_file_index;
    int64_t  unlink_rc;
    int32_t  parent_pid;
    int32_t  child_pid;
    uint32_t euid;
    uint32_t flags;
    uint8_t  nonce[16];
    uint64_t usr_free_bytes;
    uint64_t setting_free_bytes;
    uint32_t files_total;
    uint32_t files_applied;
    uint32_t files_already_applied;
    uint32_t files_verified;
    int32_t  remount_ro_errno;
    int32_t  wbi_drop_errno;
    int32_t  wbi_mode_errno;
    uint8_t  bootin_sha256[32];
    uint8_t  bootin_real_sha256[32];
    uint8_t  rollback_ard_sha256[32];
    uint8_t  wbi_mode_before[8];
    uint8_t  wbi_mode_after[8];
    uint32_t crc32;
} A6WorkerResult;

_Static_assert(sizeof(AfdHeader) == 32, "AfdHeader must be 32 bytes");
_Static_assert(sizeof(AfdFileHeader) == 88, "AfdFileHeader must be 88 bytes");
_Static_assert(sizeof(AfdChunkHeader) == 16, "AfdChunkHeader must be 16 bytes");
_Static_assert(sizeof(A6WorkerRequest) == 240, "A6WorkerRequest must be 240 bytes");
_Static_assert(offsetof(A6WorkerRequest, crc32) == 236, "A6WorkerRequest crc32 offset must be 236");
_Static_assert(sizeof(A6WorkerRequestV2) == 244, "A6WorkerRequestV2 must be 244 bytes");
_Static_assert(offsetof(A6WorkerRequestV2, crc32) == 240, "A6WorkerRequestV2 crc32 offset must be 240");
_Static_assert(sizeof(A6WorkerResult) == 228, "A6WorkerResult must be 228 bytes");
_Static_assert(offsetof(A6WorkerResult, crc32) == 224, "A6WorkerResult crc32 offset must be 224");

#endif
