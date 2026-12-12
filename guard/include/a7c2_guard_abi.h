#ifndef A7C2_GUARD_ABI_H
#define A7C2_GUARD_ABI_H

#include <stdint.h>

#define GUARD_STATE_MAGIC   "A7GRD001"
#define ARD_FILE_MAGIC      "A7ARD001"
#define BMF_FILE_MAGIC      "A7BMF001"

#define GUARD_ABI_VERSION   1u
#define ARD_MAX_FILES       128u
#define BMF_MAX_ENTRIES     128u
#define GUARD_MAX_PATH      255u

/* Aspect6 offline candidate: v1 M3 drill records are NOT v2 transaction records. */
#define A6_TX_FILES        73u
#define A6_TX_RETRIES      2u
#define A6_TX_STATE_WRITES 9u
#define A6_TX_TOOL_LIMIT   65536u
#define A6_TX_CONSOLE_LIMIT 512u
#define A6_TX_LIMIT        1048576u
#define A6_TX_STATE_MAGIC  "A6TXS002"
#define A6_TX_REQ_MAGIC    "A6TXQ002"
#define A6_TX_VERSION     2u

enum AspectTxPhase {
    TX_QUEUED = 1, TX_APPLYING, TX_READY, TX_TRIAL,
    TX_RECOVERING, TX_ROLLED_BACK, TX_HOLD, TX_COMMITTED,
};

typedef struct TxEndpoint {
    const char *target;
    uint32_t flags;
    uint64_t before_size;
    uint64_t after_size;
    uint8_t  before_sha256[32];
    uint8_t  after_sha256[32];
} TxEndpoint;

typedef struct __attribute__((packed)) AspectGuardState {
    uint8_t  magic[8];
    uint32_t version, mode, phase, boot_pending, rollback_attempts;
    int32_t  last_errno;
    uint8_t  generation[32]; /* SHA-256 binding both endpoint sets and both ARDs. */
    uint32_t crc32;
} AspectGuardState;

_Static_assert(sizeof(AspectGuardState) == 68, "AspectGuardState wire size");

int aspect_tx_stage(void);
int aspect_tx_boot(char **argv, char **envp);

enum GuardMode {
    GUARD_MODE_DISABLED     = 0,
    GUARD_MODE_SD_BIND      = 1,
    GUARD_MODE_FLASH_DELTA  = 2,
    GUARD_MODE_ROLLED_BACK  = 3,
    GUARD_MODE_RESCUE_FORCE = 4,
    GUARD_MODE_RECOVERY_REQUIRED = 5,
};

enum GuardFlags {
    GUARD_FLAG_WBI_DROP             = 1u << 0,
    GUARD_FLAG_REBOOT_ON_ROLLBACK   = 1u << 1,
    GUARD_FLAG_SKIP_HEALTH_CHILD    = 1u << 2,
    GUARD_FLAG_PENDING_FORWARD      = 1u << 3,
};

enum GuardEvent {
    EVENT_NONE                    = 0,
    EVENT_PASS_DISABLED           = 1,
    EVENT_FAIL_OPEN               = 2,
    EVENT_ARMED_SD_BIND           = 3,
    EVENT_ARMED_FLASH             = 4,
    EVENT_HEALTH_OK               = 5,
    EVENT_SD_BIND_SKIPPED         = 6,
    EVENT_ROLLED_BACK             = 7,
    EVENT_ROLLBACK_FAILED         = 8,
    EVENT_FASTBOOT_DOUBLE_CRASH   = 9,
    EVENT_FASTBOOT_RETRY_EXCEEDED = 10,
    EVENT_FASTBOOT_RESCUE_TRIGGER = 11,
    EVENT_SD_BIND_FAIL_OPEN       = 12,
};

enum ArdEntryFlags {
    ARD_ENTRY_ON_USR          = 1u << 0,
    ARD_ENTRY_REQUIRES_REBOOT = 1u << 1,
};

typedef struct __attribute__((packed)) GuardState {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t mode;
    uint32_t boot_pending;
    uint32_t rollback_attempts;
    uint32_t max_rollback_retry;
    uint32_t flags;
    uint32_t health_delay_sec;
    uint32_t last_event;
    int32_t  last_errno;
    uint32_t boot_count;
    uint32_t reserved[3];
    uint32_t crc32;
} GuardState;

typedef struct __attribute__((packed)) ArdHeader {
    uint8_t  magic[8];
    uint16_t version;
    uint16_t flags;
    uint32_t file_count;
    uint32_t total_bytes;
    uint32_t reserved[2];
    uint32_t payload_crc32;
} ArdHeader;

typedef struct __attribute__((packed)) ArdFileHeader {
    uint16_t path_len;
    uint16_t chunk_count;
    uint32_t entry_flags;
    uint64_t orig_size;
    uint8_t  orig_sha256[32];
} ArdFileHeader;

typedef struct __attribute__((packed)) ArdChunkHeader {
    uint64_t offset;
    uint32_t length;
    uint32_t reserved;
} ArdChunkHeader;

typedef struct __attribute__((packed)) BmfHeader {
    uint8_t  magic[8];
    uint16_t version;
    uint16_t flags;
    uint32_t entry_count;
    uint32_t total_bytes;
    uint32_t reserved[2];
    uint32_t payload_crc32;
} BmfHeader;

typedef struct __attribute__((packed)) BmfEntryHeader {
    uint16_t sd_path_len;
    uint16_t tgt_path_len;
    uint32_t entry_flags;
    uint8_t  expected_sha256[32];
} BmfEntryHeader;

_Static_assert(sizeof(GuardState) == 64, "GuardState must be 64 bytes");
_Static_assert(sizeof(ArdHeader) == 32, "ArdHeader must be 32 bytes");
_Static_assert(sizeof(ArdFileHeader) == 48, "ArdFileHeader must be 48 bytes");
_Static_assert(sizeof(ArdChunkHeader) == 16, "ArdChunkHeader must be 16 bytes");
_Static_assert(sizeof(BmfHeader) == 32, "BmfHeader must be 32 bytes");
_Static_assert(sizeof(BmfEntryHeader) == 40, "BmfEntryHeader must be 40 bytes");

#define PATH_BOOTIN_REAL       "/usr/bin/bootin.real.elf"
#define PATH_SEN_ELF           "/usr/bin/sen.elf"
#define PATH_GUARD_DIR         "/setting/a7c2_guard"
#define PATH_GUARD_STATE       "/setting/a7c2_guard/state"
#define PATH_GUARD_STATE_TMP   "/setting/a7c2_guard/state.tmp"
#define PATH_RESCUE_ONCE       "/setting/a7c2_guard/rescue_once"
#define PATH_ROLLBACK_ARD      "/setting/a7c2_guard/rollback/rollback.ard1"
#define PATH_FORWARD_ARD       "/setting/a7c2_guard/forward.ard1"
#define PATH_SEN_DIR           "/setting/sen"
#define PATH_SEN_SMODE         "/setting/sen/smode"
#define PATH_SEN_ARMED         "/setting/a7c2_guard/sen_armed"

#define PATH_SD_MNT            "/tmp/a7c2_sd"
#define PATH_SD_MOD_PREFIX     "/tmp/a7c2_sd/a7c2_mod/"
#define PATH_SD_BIND_BMF       "/tmp/a7c2_sd/a7c2_mod/bind.bmf1"
#define PATH_DEV_SD_EXT2       "/dev/mmca2"
#define PATH_DEV_SD_VFAT       "/dev/mmca1"

#define PATH_WBI_DROP          "/sys/power/image_drop"
#define PATH_WBI_MODE          "/sys/power/image_mode"
#define PATH_USR_MNT           "/usr"

#endif
