#ifndef A7C2_M3_INSTALLER_ABI_H
#define A7C2_M3_INSTALLER_ABI_H

#include <stddef.h>
#include <stdint.h>

#define M3_REQ_MAGIC                    "A7M3Q001"
#define M3_REQ_V2_MAGIC                 "A7M3Q002"
#define M3_RES_MAGIC                    "A7M3R001"
#define M3_ABI_VERSION                  1u
#define M3_ABI_VERSION_V2               2u
#define M3_NONCE_SIZE                   16u
#define M3_REQ_SIZE                     276u
#define M3_REQ_V2_SIZE                  280u
#define M3_RES_SIZE                     204u

/* /tmp/jiritsu staging allowlist paths */
#define M3_PATH_SELF                    "/tmp/jiritsu/libJit.so"
#define M3_PATH_REQ                     "/tmp/jiritsu/a7c2_m3.req"
#define M3_PATH_SHIM                    "/tmp/jiritsu/a7c2_m3.shim"
#define M3_PATH_ARD                     "/tmp/jiritsu/a7c2_m3.ard"
#define M3_PATH_DRILL                   "/tmp/jiritsu/a7c2_m3.drill"
#define M3_PATH_RES_TMP                 "/tmp/jiritsu/a7c2_m3.tmp"
#define M3_PATH_RES                     "/tmp/jiritsu/a7c2_m3.res"

/* Camera precheck and target paths */
#define M3_PATH_PRELOAD                 "/etc/ld.so.preload"
#define M3_PATH_JBUSY                   "/tmp/jbusy"
#define M3_PATH_USR_MNT                 "/usr"
#define M3_PATH_SETTING_MNT             "/setting"
#define M3_PATH_BOOTIN_DIR              "/usr/bin"
#define M3_PATH_BOOTIN                  "/usr/bin/bootin.elf"
#define M3_PATH_BOOTIN_NEW              "/usr/bin/bootin.elf.new"
#define M3_PATH_BOOTIN_REAL             "/usr/bin/bootin.real.elf"
#define M3_PATH_BOOTIN_REAL_TMP         "/usr/bin/bootin.real.elf.tmp"

#define M3_PATH_GUARD_DIR               "/setting/a7c2_guard"
#define M3_PATH_ROLLBACK_DIR            "/setting/a7c2_guard/rollback"
#define M3_PATH_GUARD_STATE             "/setting/a7c2_guard/state"
#define M3_PATH_GUARD_STATE_TMP         "/setting/a7c2_guard/state.tmp"
#define M3_PATH_RESCUE_ONCE             "/setting/a7c2_guard/rescue_once"
#define M3_PATH_SEN_ARMED               "/setting/a7c2_guard/sen_armed"
#define M3_PATH_ROLLBACK_ARD            "/setting/a7c2_guard/rollback/rollback.ard1"
#define M3_PATH_ROLLBACK_ARD_TMP        "/setting/a7c2_guard/rollback/rollback.ard1.tmp"
#define M3_PATH_DRILL_TARGET            "/setting/a7c2_guard/drill_target.bin"
#define M3_PATH_DRILL_TARGET_TMP        "/setting/a7c2_guard/drill_target.bin.tmp"

#define M3_PATH_WBI_DROP                "/sys/power/image_drop"
#define M3_PATH_WBI_MODE                "/sys/power/image_mode"

/* Minimum free space thresholds enforced inside C worker */
#define M3_MIN_USR_FREE_BYTES           (256ULL * 1024ULL)
#define M3_MIN_SETTING_FREE_BYTES       (256ULL * 1024ULL)

enum M3Operation {
    M3_OP_STATUS_VERIFY      = 0,
    M3_OP_INSTALL_GUARD      = 1,
    M3_OP_ARM_HARMLESS_DRILL = 2,
    M3_OP_UNINSTALL_GUARD    = 3,
};

enum M3RequestFlags {
    M3_REQ_FLAG_WBI_DROP = 1u << 0,
};

enum M3ResultFlags {
    M3_RES_FLAG_PRELOAD_ABSENT       = 1u << 0,
    M3_RES_FLAG_JBUSY_ABSENT         = 1u << 1,
    M3_RES_FLAG_USR_RO_VERIFIED      = 1u << 2,
    M3_RES_FLAG_WBI_DROPPED          = 1u << 3,
    M3_RES_FLAG_BOOTIN_REAL_PRESENT  = 1u << 4,
    M3_RES_FLAG_GUARD_STATE_PRESENT  = 1u << 5,
    M3_RES_FLAG_DRILL_TARGET_PRESENT = 1u << 6,
};

/* 276 bytes, packed little-endian: <8sIII16s32s32s64sI32sI32sI32sI */
typedef struct __attribute__((packed)) M3WorkerRequest {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t op;
    uint32_t flags;
    uint8_t  nonce[16];
    uint8_t  expected_stock_bootin_sha256[32];
    uint8_t  expected_shim_sha256[32];
    uint8_t  state_payload[64];
    uint32_t ard_size;
    uint8_t  ard_sha256[32];
    uint32_t drill_orig_size;
    uint8_t  drill_orig_sha256[32];
    uint32_t drill_mut_size;
    uint8_t  drill_mut_sha256[32];
    uint32_t crc32;
} M3WorkerRequest;

/* 280 bytes, packed little-endian: <8sIII16s32s32s68sI32sI32sI32sI */
typedef struct __attribute__((packed)) M3WorkerRequestV2 {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t op;
    uint32_t flags;
    uint8_t  nonce[16];
    uint8_t  expected_stock_bootin_sha256[32];
    uint8_t  expected_shim_sha256[32];
    uint8_t  state_payload[68];
    uint32_t ard_size;
    uint8_t  ard_sha256[32];
    uint32_t drill_orig_size;
    uint8_t  drill_orig_sha256[32];
    uint32_t drill_mut_size;
    uint8_t  drill_mut_sha256[32];
    uint32_t crc32;
} M3WorkerRequestV2;

/* 204 bytes, packed little-endian: <8sIIiiqiiII16sQQII32s32s32s8s8sI */
typedef struct __attribute__((packed)) M3WorkerResult {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t op;
    int32_t  status_rc;
    int32_t  step_failed;
    int64_t  unlink_rc;
    int32_t  parent_pid;
    int32_t  child_pid;
    uint32_t euid;
    uint32_t flags;
    uint8_t  nonce[16];
    uint64_t usr_free_bytes;
    uint64_t setting_free_bytes;
    uint32_t bootin_size;
    uint32_t bootin_real_size;
    uint8_t  bootin_sha256[32];
    uint8_t  bootin_real_sha256[32];
    uint8_t  drill_target_sha256[32];
    uint8_t  wbi_mode_before[8];
    uint8_t  wbi_mode_after[8];
    uint32_t crc32;
} M3WorkerResult;

_Static_assert(sizeof(M3WorkerRequest) == 276, "M3WorkerRequest must be 276 bytes");
_Static_assert(offsetof(M3WorkerRequest, crc32) == 272, "M3WorkerRequest crc32 offset must be 272");
_Static_assert(sizeof(M3WorkerRequestV2) == 280, "M3WorkerRequestV2 must be 280 bytes");
_Static_assert(offsetof(M3WorkerRequestV2, crc32) == 276, "M3WorkerRequestV2 crc32 offset must be 276");
_Static_assert(sizeof(M3WorkerResult) == 204, "M3WorkerResult must be 204 bytes");
_Static_assert(offsetof(M3WorkerResult, crc32) == 200, "M3WorkerResult crc32 offset must be 200");

#endif
