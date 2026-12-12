/* A7C II 2.01 option table (10 x 184 B) registration, parent/alias registration,
 * and list-builder text fixup. Syncs ASLR-relocated callback pointers (+0x58, +0x98)
 * from native_option_table at startup so no new .rela.dyn entries are required.
 */
#include <stdint.h>
#include <stddef.h>

extern uint8_t aspect_option_table[10][184];
extern const uint8_t native_option_table[4][184];
extern void native_option_register(void *, const void *, const void *);
extern void native_option_parent_register(void *, const void *, const void *);
extern void native_option_alias_pri_fwd_register(void *, const void *, const void *);
extern void native_option_alias_pri_rev_register(void *, const void *, const void *);
extern void native_option_alias_fwd_register(void *, const void *, const void *);
extern void native_option_alias_rev_register(void *, const void *, const void *);
extern void aspect_ap_list_original(uintptr_t, void *, const uint32_t *);

static uint64_t read_u64(const uint8_t *row, size_t off)
{
    return *(const uint64_t *)(row + off);
}

static void write_u64(uint8_t *row, size_t off, uint64_t val)
{
    *(uint64_t *)(row + off) = val;
}

void aspect_register_options(void *manager)
{
    for (unsigned i = 0; i < 4; ++i) {
        write_u64(aspect_option_table[i], 0x58u, read_u64(native_option_table[i], 0x58u));
        write_u64(aspect_option_table[i], 0x98u, read_u64(native_option_table[i], 0x98u));
    }
    uint64_t row0_cb58 = read_u64(native_option_table[0], 0x58u);
    uint64_t row0_cb98 = read_u64(native_option_table[0], 0x98u);
    for (unsigned i = 0; i < 6; ++i) {
        write_u64(aspect_option_table[4 + i], 0x58u, row0_cb58);
        write_u64(aspect_option_table[4 + i], 0x98u, row0_cb98);
    }

    struct entry {
        uint32_t id;
        uint32_t reserved;
        void *row;
    } entries[6];
    for (unsigned i = 0; i < 6; ++i) {
        entries[i] = (struct entry){5632u + i, 0u, aspect_option_table[4 + i]};
    }
    native_option_register(manager, entries, entries + 6);
}

void aspect_register_parents(void *manager)
{
    uint32_t entries[6][2];
    for (unsigned i = 0; i < 6; ++i) {
        entries[i][0] = 5632u + i;
        entries[i][1] = 33u;
    }
    native_option_parent_register(manager, entries, entries + 6);
}

void aspect_register_aliases_fwd(void *manager)
{
    uint32_t entries[6][2];
    for (unsigned i = 0; i < 6; ++i) {
        entries[i][0] = 5632u + i;
        entries[i][1] = 5632u + i;
    }
    native_option_alias_fwd_register(manager, entries, entries + 6);
}

void aspect_register_aliases_rev(void *manager)
{
    uint32_t entries[6][2];
    for (unsigned i = 0; i < 6; ++i) {
        entries[i][0] = 5632u + i;
        entries[i][1] = 5632u + i;
    }
    native_option_alias_rev_register(manager, entries, entries + 6);
}

void aspect_register_aliases_pri_fwd(void *manager)
{
    uint32_t entries[6][2];
    for (unsigned i = 0; i < 6; ++i) {
        entries[i][0] = 5632u + i;
        entries[i][1] = 5632u + i;
    }
    native_option_alias_pri_fwd_register(manager, entries, entries + 6);
}

void aspect_register_aliases_pri_rev(void *manager)
{
    uint32_t entries[6][2];
    for (unsigned i = 0; i < 6; ++i) {
        entries[i][0] = 5632u + i;
        entries[i][1] = 5632u + i;
    }
    native_option_alias_pri_rev_register(manager, entries, entries + 6);
}

void aspect_ap_list_text_hook(uintptr_t context, void *view, const uint32_t *args)
{
    aspect_ap_list_original(context, view, args);
    if (!view || !args || args[2] != 33u || args[1] >= 99u) return;
    struct row {
        uint32_t kind;
        uint32_t reserved;
        uint32_t *model;
    };
    struct row *row = (struct row *)view + args[1];
    if (row->kind != 28u || !row->model || row->model[0xd30 / 4] != 10u) return;
    for (unsigned i = 0; i < 10; ++i) {
        row->model[0x30 / 4 + i] = 0xffffffffu;
        row->model[0x430 / 4 + i] = 0xffffffffu;
        row->model[0x830 / 4 + i] = ((const uint32_t *)aspect_option_table[i])[2];
    }
}
