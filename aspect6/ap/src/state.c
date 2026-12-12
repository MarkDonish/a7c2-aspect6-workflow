/* Canonical selection & /setting persistence state machine for A7C II 2.01 AP.
 * Persistence file /setting/custom_aspect_v2.dat is 16 bytes (magic 0x32505243,
 * schema 2, id 4..9, ~id) updated atomically via rename + fsync.
 * Preview/guide readers perform acquire-only atomic scalar reads with zero I/O or locks.
 */
#include <stdint.h>

extern uint32_t native_aspect_get(void);
extern void native_aspect_set(uint32_t);
extern void native_aspect_commit(uint32_t);
extern int native_open(const char *, int, ...);
extern long native_read(int, void *, unsigned long);
extern long native_write(int, const void *, unsigned long);
extern int native_close(int);
extern int native_fsync(int);
extern int native_rename(const char *, const char *);

typedef struct {
    uint32_t restore_claim;
    uint32_t selection;
    uint32_t persist_status;
} selection_state;

selection_state aspect_preview_selection_state;
static uint32_t aspect_persisted_token;
volatile uint32_t aspect_trace_last[2];

#define LOAD(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define STORE(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)

static const char config[] = "/setting/custom_aspect_v2.dat";
static const char temporary[] = "/setting/custom_aspect_v2.tmp";

void aspect_trace_stamp(uint32_t tag, uint32_t val)
{
    STORE(&aspect_trace_last[0], tag);
    STORE(&aspect_trace_last[1], val);
}

uint32_t aspect_ap_completed_selection_read(void)
{
    return LOAD(&aspect_preview_selection_state.selection);
}

static uint32_t normalize(uint32_t id)
{
    return (id >= 4u && id <= 9u) ? id : 0u;
}

uint32_t aspect_preview_publish_select(uint32_t id)
{
    uint32_t selection = 16u | normalize(id);
    uint32_t old = aspect_ap_completed_selection_read(), next;
    do {
        /* Applying and confirming the same Fn option share a guide snapshot. */
        if ((old & 31u) == selection) return old;
        next = (old >> 5) >= 0x07fffffeu
            ? 0xffffffe0u
            : (((old >> 5) + 1u) << 5) | selection;
    } while (!__atomic_compare_exchange_n(
        &aspect_preview_selection_state.selection,
        &old, next, 0, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE));
    return next;
}

void aspect_preview_initialize(void)
{
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(
            &aspect_preview_selection_state.restore_claim,
            &expected, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    uint32_t value[4], id = 0;
    int fd = native_open(config, 0x80000);
    if (fd >= 0) {
        long n = native_read(fd, value, sizeof(value));
        uint8_t extra;
        long more = native_read(fd, &extra, 1);
        int closed = native_close(fd);
        if (n == (long)sizeof(value) && more == 0 && closed == 0 &&
            value[0] == 0x32505243u && value[1] == 2u &&
            value[2] >= 4u && value[2] <= 9u && value[3] == ~value[2]) {
            id = value[2];
            STORE(&aspect_persisted_token, 0x10u | id);
        }
    }
    expected = 0;
    __atomic_compare_exchange_n(
        &aspect_preview_selection_state.selection,
        &expected, 0x30u | id, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

static void persist(uint32_t id)
{
    if (LOAD(&aspect_persisted_token) == (0x10u | id)) return;
    uint32_t value[4] = {0x32505243u, 2u, id, ~id};
    STORE(&aspect_preview_selection_state.persist_status, 1u);
    int fd = native_open(temporary, 0x80241, 0600);
    if (fd < 0) return;
    long n = native_write(fd, value, sizeof(value));
    int synced = native_fsync(fd);
    int closed = native_close(fd);
    if (n != (long)sizeof(value) || synced || closed || native_rename(temporary, config)) return;
    fd = native_open("/setting", 0x90000);
    if (fd < 0) return;
    synced = native_fsync(fd);
    closed = native_close(fd);
    if (!synced && !closed) {
        STORE(&aspect_persisted_token, 0x10u | id);
        STORE(&aspect_preview_selection_state.persist_status, 0u);
    }
}

uint32_t aspect_preview_effective(uint32_t native)
{
    aspect_preview_initialize();
    uint32_t token = aspect_ap_completed_selection_read();
    uint32_t id = token & 15u;
    return (native == 0u && (token & 16u) && id >= 4u) ? id : native;
}

uint32_t aspect_preview_menu_get(void)
{
    return aspect_preview_effective(native_aspect_get());
}

void aspect_preview_menu_set(uint32_t id)
{
    if (id > 9u) return;
    aspect_preview_initialize();
    aspect_preview_publish_select(id);
    native_aspect_set(id >= 4u ? 0u : id);
    persist(normalize(id));
}

uint32_t aspect_preview_before_apply(uint32_t alias)
{
    if (alias >= 126u && alias <= 129u) {
        aspect_preview_initialize();
        aspect_preview_publish_select(0u);
        persist(0u);
    } else if (alias >= 5632u && alias <= 5637u) {
        uint32_t id = alias - 5632u + 4u;
        aspect_trace_stamp(22u, alias);
        aspect_preview_initialize();
        aspect_preview_publish_select(id);
        persist(id);
        return 126u;
    }
    return alias;
}

void aspect_preview_menu_commit(uint32_t alias)
{
    aspect_trace_stamp(42u, alias);
    uint32_t id;
    if (alias >= 126u && alias <= 129u) {
        id = alias - 126u;
    } else if (alias >= 5632u && alias <= 5637u) {
        id = alias - 5632u + 4u;
    } else {
        return;
    }
    aspect_preview_initialize();
    aspect_preview_publish_select(id);
    native_aspect_commit(id >= 4u ? 126u : alias);
    persist(normalize(id));
}
