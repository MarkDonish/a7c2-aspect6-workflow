"""Exercise the shared C admission policy in a native, syscall-free harness."""
from pathlib import Path
import os
import subprocess


def test_guard_states_and_chunk_boundaries(tmp_path: Path):
    applier = Path(__file__).resolve().parents[1]
    c = tmp_path / "admission.c"
    out = tmp_path / "admission"
    c.write_text(r"""
#include <assert.h>
#include "aspect6_applier_abi.h"

int main(void) {
    GuardState state = {0};
    const uint32_t errors[] = {EVENT_ROLLBACK_FAILED, EVENT_FASTBOOT_DOUBLE_CRASH,
                               EVENT_FASTBOOT_RETRY_EXCEEDED, EVENT_FASTBOOT_RESCUE_TRIGGER};
    const uint32_t resume = A6_REQ_FLAG_ALLOW_ALREADY_APPLIED;
    assert(a6_state_allows_request(&state, A6_OP_PRECHECK, 0));
    assert(!a6_state_allows_request(&state, A6_OP_APPLY_DELTA, resume));
    state.mode = GUARD_MODE_ROLLED_BACK;
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        state.last_event = errors[i];
        assert(!a6_state_allows_request(&state, A6_OP_STAGE_EARLY_BOOT, resume));
        assert(a6_state_allows_request(&state, A6_OP_STAGE_ROLLBACK, 0));
    }
    state.last_event = EVENT_ROLLED_BACK;
    state.last_errno = -5; /* Can record the fault that initiated a successful rollback. */
    assert(a6_state_allows_request(&state, A6_OP_STAGE_EARLY_BOOT, 0));
    state.mode = GUARD_MODE_FLASH_DELTA;
    assert(!a6_state_allows_request(&state, A6_OP_STAGE_EARLY_BOOT, 0));
    assert(a6_state_allows_request(&state, A6_OP_STAGE_EARLY_BOOT, resume));
    state.boot_pending = 1;
    assert(!a6_state_allows_request(&state, A6_OP_PRECHECK, resume));
    assert(a6_state_allows_request(&state, A6_OP_STAGE_ROLLBACK, 0));
    state.mode = GUARD_MODE_RECOVERY_REQUIRED;
    assert(!a6_state_allows_request(&state, A6_OP_STAGE_EARLY_BOOT, resume));
    assert(a6_state_allows_request(&state, A6_OP_STAGE_ROLLBACK, 0));
    state.boot_pending = 2;
    assert(!a6_state_allows_request(&state, A6_OP_STAGE_ROLLBACK, 0));
    assert(a6_chunk_fits(16, 1, 20));
    assert(a6_chunk_fits(16, 4, 20));
    assert(!a6_chunk_fits(16, 0, 20));
    assert(!a6_chunk_fits(16, 3, 19));
    assert(!a6_chunk_fits(21, 1, 20));
    assert(!a6_chunk_fits(UINT64_MAX, 1, 20));
    assert(!a6_chunk_fits(0, UINT32_MAX, UINT32_MAX));
    return 0;
}
""", encoding="utf-8")
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-I", str(applier / "include"), "-I", str(applier.parents[1] / "guard/include"),
                    str(c), "-o", str(out)], check=True)
    subprocess.run([str(out)], check=True)
