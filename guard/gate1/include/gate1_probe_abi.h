#ifndef A7C2_GATE1_PROBE_ABI_H
#define A7C2_GATE1_PROBE_ABI_H

#include <stdint.h>

#define GATE1_REPORT_MAGIC      "A7G1R001"
#define GATE1_ABI_VERSION       1u
#define GATE1_HEADER_SIZE       64u
#define GATE1_NONCE_SIZE        16u

#define GATE1_PATH_SELF         "/tmp/jiritsu/libJit.so"
#define GATE1_PATH_NONCE        "/tmp/jiritsu/a7c2_gate1.nonce"
#define GATE1_PATH_REPORT_TMP   "/tmp/jiritsu/a7c2_gate1.tmp"
#define GATE1_PATH_REPORT       "/tmp/jiritsu/a7c2_gate1.report"
#define GATE1_PATH_PRELOAD      "/etc/ld.so.preload"
#define GATE1_PATH_JBUSY        "/tmp/jbusy"

enum Gate1HeaderFlags {
    GATE1_FLAG_PRELOAD_ABSENT = 1u << 0,
    GATE1_FLAG_JBUSY_ABSENT   = 1u << 1,
    GATE1_FLAG_ALL_HASHES_OK  = 1u << 2,
    GATE1_FLAG_NONCE_OK       = 1u << 3,
};

enum Gate1TlvFlags {
    GATE1_TLV_FLAG_OK        = 0u,
    GATE1_TLV_FLAG_ERROR     = 1u << 0,
    GATE1_TLV_FLAG_TRUNCATED = 1u << 1,
};

enum Gate1TlvType {
    GATE1_TLV_PROC_SELF_STATUS        = 0x0001u,
    GATE1_TLV_PROC_VERSION            = 0x0002u,
    GATE1_TLV_PROC_MOUNTS             = 0x0003u,
    GATE1_TLV_PROC_MODULES            = 0x0004u,
    GATE1_TLV_PROC_PARTITIONS         = 0x0005u,
    GATE1_TLV_PROC_FILESYSTEMS        = 0x0006u,
    GATE1_TLV_PROC_UPTIME             = 0x0007u,
    GATE1_TLV_PROC_SELF_CMDLINE       = 0x0008u,
    GATE1_TLV_PROC_SELF_MAPS_FILTERED = 0x0009u,
    GATE1_TLV_SYS_POWER_WBI           = 0x000Au,
    GATE1_TLV_PROC_UDM_INFO           = 0x000Bu,
    GATE1_TLV_DEV_AND_SYS_LIST        = 0x000Cu,
    GATE1_TLV_SETTING_TREE            = 0x000Du,
    GATE1_TLV_STATFS_ENTRIES          = 0x000Eu,
    GATE1_TLV_BLOCK_SUPERBLOCK_PROBES = 0x000Fu,
    GATE1_TLV_FILE_SHA256_ENTRIES     = 0x0010u,
    GATE1_TLV_PROC_KEY_PIDS           = 0x0011u,
    GATE1_TLV_PRECHECK_ERRNOS         = 0x0012u,
};

typedef struct __attribute__((packed)) Gate1ReportHeader {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t header_size;
    uint32_t payload_size;
    uint32_t payload_crc32;
    uint8_t  nonce[16];
    int64_t  unlink_rc;
    int32_t  parent_pid;
    int32_t  child_pid;
    uint32_t euid;
    uint32_t flags;
} Gate1ReportHeader;

typedef struct __attribute__((packed)) Gate1Tlv {
    uint16_t type;
    uint16_t flags;
    uint32_t length;
} Gate1Tlv;

_Static_assert(sizeof(Gate1ReportHeader) == 64, "Gate1ReportHeader must be 64 bytes");
_Static_assert(sizeof(Gate1Tlv) == 8, "Gate1Tlv must be 8 bytes");

#endif
