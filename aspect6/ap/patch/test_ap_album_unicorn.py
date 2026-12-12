"""Replay the native single-photo path with an in-memory JPEG decode reply."""
from __future__ import annotations

import struct

import pytest
from unicorn import UC_HOOK_CODE, Uc
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2

from test_ap_unicorn import APHarness, PATCHED_BYTES, SCRATCH_BASE, SPEC, _w32


CUSTOM_SIZES = [(1616, 568), (1616, 600), (1344, 1080), (1264, 1080), (1616, 696), (1616, 688)]
CUSTOM_SIZES += [tuple(size) for ratio in SPEC["aspect_ratios"] for size in ratio["sizes_ff_apsc"]]


class AlbumPlayback:
    def __init__(self) -> None:
        self.h = APHarness()
        self.mu = self.h.mu
        self.seq = SCRATCH_BASE + 0x90000
        self.decoded = ()
        self.scaled = ()
        self.scale_history: list[tuple[tuple[int, ...], tuple[int, ...]]] = []
        self.fills = 0
        self.cache_clear = ()
        self.fail_next_scale = False
        self.size = (0, 0)
        for addr, count in ((0x04B60000, 0x1000), (0x04C0F000, 0x2000), (0x03680000, 0x1000)):
            self.mu.mem_map(addr, count)
            self.mu.mem_write(addr, PATCHED_BYTES[addr:addr + count])
        self.mu.mem_map(0x05EEE000, 0x1000)
        self.mu.mem_write(0x05EEE000, PATCHED_BYTES[0x05EDE000:0x05EDF000])
        # The unrelocated factory binary points the VGA layout at this table.
        self.mu.mem_map(0x04C65000, 0x1000)
        self.mu.mem_write(0x04C65000, PATCHED_BYTES[0x04C65000:0x04C66000])
        self.mu.mem_map(0x05BA4000, 0x1000)
        self.mu.mem_write(0x05BA4DE8, struct.pack("<Q", 0x04C65150))
        callbacks = {
            0x0165D270: self.memset,
            0x0165D3E0: self.memcpy,
            0x01660080: self.noop,
            0x0303DF28: self.noop,
            0x0303DF7C: self.allocate,
            0x03073A50: self.noop,
            0x034D3C08: self.mpr_reply,
            0x034D36E8: self.completed,
            0x034C5174: self.display_config,
            0x034C7F18: self.decode,
            0x034C7F58: self.scale,
            0x034C7FD8: self.fill,
            0x036804C8: self.noop,
        }
        for addr, callback in callbacks.items():
            _w32(self.mu, addr, 0xD65F03C0)
            self.mu.hook_add(UC_HOOK_CODE, callback, begin=addr, end=addr)

    def rectangle(self, address: int) -> tuple[int, ...]:
        return struct.unpack("<10H", self.mu.mem_read(address, 20))

    def noop(self, uc: Uc, *_: object) -> None:
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def memset(self, uc: Uc, *_: object) -> None:
        pointer, byte, length = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        uc.mem_write(pointer, bytes([byte & 255]) * length)

    def memcpy(self, uc: Uc, *_: object) -> None:
        pointer, source, length = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        uc.mem_write(pointer, bytes(uc.mem_read(source, length)))

    def allocate(self, uc: Uc, *_: object) -> None:
        target = uc.reg_read(UC_ARM64_REG_X1)
        uc.mem_write(target, struct.pack("<6Q", 0, 0, 0x123456, 0, 0, 0))
        uc.reg_write(UC_ARM64_REG_X0, 1)

    def mpr_reply(self, uc: Uc, *_: object) -> None:
        # The AP receives its selected JPEG's dimensions here, before SDF does the hardware decode.
        reply = uc.reg_read(UC_ARM64_REG_X1)
        _w32(uc, reply + 0x708, self.size[0])
        _w32(uc, reply + 0x70C, self.size[1])
        _w32(uc, reply + 0x73C, 1)

    def completed(self, uc: Uc, *_: object) -> None:
        _w32(uc, uc.reg_read(UC_ARM64_REG_X1), 0)

    def display_config(self, uc: Uc, *_: object) -> None:
        uc.reg_write(UC_ARM64_REG_X0, SCRATCH_BASE + 0x95000)

    def decode(self, uc: Uc, *_: object) -> None:
        self.decoded = self.rectangle(uc.reg_read(UC_ARM64_REG_X0) + 0x60)
        self.completed(uc)

    def scale(self, uc: Uc, *_: object) -> None:
        request = uc.reg_read(UC_ARM64_REG_X0)
        self.scaled = (self.rectangle(request + 0x30), self.rectangle(request + 0x88))
        self.scale_history.append(self.scaled)
        _w32(uc, uc.reg_read(UC_ARM64_REG_X1), int(self.fail_next_scale))
        self.fail_next_scale = False

    def fill(self, uc: Uc, *_: object) -> None:
        self.fills += 1
        request = uc.reg_read(UC_ARM64_REG_X0)
        self.cache_clear = tuple(uc.mem_read(request + 0x5C, 7))
        self.completed(uc)

    def run(
        self, size: tuple[int, int], route: int = 1, layout: int = 0, backdrop: bool = False,
        *, vga_cache: bool = False,
    ) -> tuple[int, ...]:
        self.size = size
        self.decoded = self.scaled = ()
        self.scale_history.clear()
        self.fills = 0
        self.mu.mem_write(self.seq, bytes(0x1500))
        _w32(self.mu, self.seq + 0x116C, layout)
        _w32(self.mu, self.seq + 0x14C0, 1)
        _w32(self.mu, self.seq + 0x14D8, int(backdrop))
        _w32(self.mu, self.seq + 0x1498, route)
        self.mu.mem_write(self.seq + 0x12A, b"\x01")
        self.mu.mem_write(SCRATCH_BASE + 0x950E0, bytes([int(vga_cache)]))
        if vga_cache:
            # create_vga_yuv at 0x033d53f8 requests a VGA working buffer.
            self.mu.mem_write(self.seq + 0x14DC, b"\x01")
        assert self.h.call_va(0x030418C8, regs={UC_ARM64_REG_X0: self.seq}) == 1
        return self.rectangle(self.seq + 0x1110 + 0x30)

    def copy_vga_cache(self, source_offset: int = 0x100000, dest_offset: int = 0x200000) -> tuple[int, ...]:
        dest = self.seq + 0x2100
        result = self.seq + 0x2200
        # SDF maps each buffer from these file offsets and lengths.
        width, height = self.rectangle(self.seq + 0x1140)[:2]
        self.mu.mem_write(self.seq + 0x1130, struct.pack("<QI", source_offset, width * height * 2))
        self.mu.mem_write(dest + 0x20, struct.pack("<QI", dest_offset, 640 * 480 * 2))
        self.h.call_va(0x030414B0, regs={
            UC_ARM64_REG_X0: self.seq,
            UC_ARM64_REG_X1: dest,
            UC_ARM64_REG_X2: result,
        })
        return self.rectangle(result)


@pytest.fixture(scope="module")
def album() -> AlbumPlayback:
    return AlbumPlayback()


@pytest.mark.parametrize("size", CUSTOM_SIZES)
def test_secondary_scale_uses_the_decoded_picture_area(album: AlbumPlayback, size: tuple[int, int]) -> None:
    published = album.run(size)
    source, dest = album.scaled
    x, y, width, height = album.decoded[6:]
    assert source[:2] == album.decoded[:2]
    assert source[2:] == (x, y, width, height, 0, 0, width, height)
    assert published == dest
    # Native placement rounds on the display grid; verify scaling against
    # the decoded pixels, including the stock rows and 16px-aligned JDEC sizes.
    assert abs(dest[9] - dest[8] * height / width) < 8


@pytest.mark.parametrize("size", [(1616, 1080), (1440, 1080), (1088, 1080), (1920, 1080), (1650, 707)])
def test_secondary_scale_leaves_native_or_already_tight_input_unchanged(
    album: AlbumPlayback, size: tuple[int, int]
) -> None:
    album.run(size)
    assert album.scaled[0] == album.decoded


def test_direct_decode_preserves_gallery_descriptor(album: AlbumPlayback) -> None:
    assert album.run((1616, 696), route=0) == album.decoded
    assert not album.scaled


@pytest.mark.parametrize("size", CUSTOM_SIZES)
def test_vga_copy_excludes_padding_and_keeps_picture_position(
    album: AlbumPlayback, size: tuple[int, int]
) -> None:
    published = album.run(size, route=0, layout=2, vga_cache=True)
    assert published[:6] == (640, 480, 0, 0, 640, 480)
    x, y, width, height = published[6:]
    previous_fills = album.fills
    album.copy_vga_cache()
    source, dest = album.scaled
    assert source == (640, 480, x, y, width, height, 0, 0, width, height)
    assert dest == published
    assert album.fills == previous_fills + 1
    assert bytes(album.cache_clear) == struct.pack("<HHBBB", 640, 480, 0, 128, 128)


@pytest.mark.parametrize("source,dest", [(0, 0x200000), (0x100000, 0), (0x100000, 0x120000)])
def test_vga_copy_skips_clear_for_invalid_or_overlapping_buffers(
    album: AlbumPlayback, source: int, dest: int
) -> None:
    album.run((1264, 1080), route=0, layout=2, vga_cache=True)
    previous_fills = album.fills
    album.copy_vga_cache(source, dest)
    full = (640, 480, 0, 0, 640, 480, 0, 0, 640, 480)
    assert album.scaled == (full, full)
    assert album.fills == previous_fills


def test_vga_copy_retries_stock_geometry_if_cropped_scale_fails(album: AlbumPlayback) -> None:
    album.run((1264, 1080), route=0, layout=2, vga_cache=True)
    prior_scales = len(album.scale_history)
    album.fail_next_scale = True
    album.copy_vga_cache()
    full = (640, 480, 0, 0, 640, 480, 0, 0, 640, 480)
    assert len(album.scale_history) == prior_scales + 2
    assert album.scaled == (full, full)


def test_vga_copy_leaves_stock_full_canvas_path_unchanged(album: AlbumPlayback) -> None:
    album.run((1616, 1080), route=0, layout=2, vga_cache=True)
    previous_fills = album.fills
    album.copy_vga_cache()
    full = (640, 480, 0, 0, 640, 480, 0, 0, 640, 480)
    assert album.scaled == (full, full)
    assert album.fills == previous_fills


@pytest.mark.parametrize("display_table", [0x04C65F28, 0x04C65D68])
@pytest.mark.parametrize("route", [0, 1])
@pytest.mark.parametrize("size", CUSTOM_SIZES)
def test_native_vga_layout_fits_active_pixels_with_par(
    album: AlbumPlayback, size: tuple[int, int], route: int, display_table: int,
) -> None:
    config = SCRATCH_BASE + 0x95000
    album.mu.mem_write(config, PATCHED_BYTES[display_table:display_table + 0x100])
    try:
        frame = album.run(size, route=route, vga_cache=True)
        previous_fills = album.fills
        published = album.copy_vga_cache(dest_offset=0x900000)
        source, dest = album.scaled
        x, y, width, height = frame[6:]
        assert source == (*frame[:2], frame[2] + x, frame[3] + y, width, height,
                          0, 0, width, height)
        assert dest == published
        # 0x04C65D68 is A7C II 3:2 Back LCD (PAR = 9/8); 0x04C65F28 is 4:3 EVF (PAR = 1/1).
        par = 9.0 / 8.0 if display_table == 0x04C65D68 else 1.0
        phys_ar = (dest[8] * par) / dest[9]
        true_ar = width / height
        assert abs(phys_ar / true_ar - 1.0) < 0.015, (
            f"display={hex(display_table)} size={size} route={route}: "
            f"dst={dest[6:]} phys_ar={phys_ar:.4f} vs true={true_ar:.4f}"
        )
        # Must use full width (640) or full height (480) — zero 4-side windowboxing.
        assert dest[8] == 640 or dest[9] == 480
        assert dest[8] % 4 == dest[9] % 2 == 0
        assert (dest[6] + dest[8] <= 640) and (dest[7] + dest[9] <= 480)
        assert album.fills == previous_fills + 1
    finally:
        album.mu.mem_write(config, bytes(0x100))


def test_native_vga_layout_exact_lcd_and_evf_boxes(album: AlbumPlayback) -> None:
    config = SCRATCH_BASE + 0x95000
    expected = {
        0x04C65D68: {  # 3:2 Back LCD (PAR = 9/8)
            (1616, 568): (0, 114, 640, 252),
            (1616, 600): (0, 106, 640, 268),
            (1344, 1080): (54, 0, 532, 480),
            (1264, 1080): (70, 0, 500, 480),
            (1616, 696): (0, 85, 640, 310),
            (1616, 688): (0, 87, 640, 306),  # exact pixel match to Sony native class 6
        },
        0x04C65F28: {  # 4:3 EVF (PAR = 1/1)
            (1616, 568): (0, 128, 640, 224),
            (1616, 600): (0, 121, 640, 238),
            (1344, 1080): (22, 0, 596, 480),
            (1264, 1080): (40, 0, 560, 480),
            (1616, 696): (0, 102, 640, 276),
            (1616, 688): (0, 104, 640, 272),  # exact pixel match to Sony native class 6
        },
    }
    try:
        for display_table, cases in expected.items():
            album.mu.mem_write(config, PATCHED_BYTES[display_table:display_table + 0x100])
            for size, exp_box in cases.items():
                album.run(size, route=0, vga_cache=True)
                pub = album.copy_vga_cache(dest_offset=0x900000)
                assert pub[6:] == exp_box, f"disp={hex(display_table)} size={size}: got {pub[6:]} != {exp_box}"
    finally:
        album.mu.mem_write(config, bytes(0x100))


@pytest.mark.parametrize(("display_table", "fail_scale"), [(0x04C662A8, False), (0x04C65F28, True)])
def test_native_vga_layout_retains_stock_rectangle_on_fallback(
    album: AlbumPlayback, display_table: int, fail_scale: bool,
) -> None:
    config = SCRATCH_BASE + 0x95000
    album.mu.mem_write(config, PATCHED_BYTES[display_table:display_table + 0x100])
    try:
        frame = album.run((1616, 696), route=0, vga_cache=True)
        album.fail_next_scale = fail_scale
        published = album.copy_vga_cache(dest_offset=0x900000)
        source, dest = album.scaled
        assert source[:6] == frame[:6]
        assert dest == published
        # Since Hook 43 decodes (1616, 696) cleanly to 1920x824, fallback on fail_scale=True
        # also receives the clean 1920x824 geometry rather than padded 3:2.
        assert dest[6:] == ((0, 104, 640, 272) if fail_scale else (320, 0, 0, 0))
    finally:
        album.mu.mem_write(config, bytes(0x100))


@pytest.mark.parametrize("route", [0, 1])
@pytest.mark.parametrize("size", CUSTOM_SIZES)
def test_final_album_scale_uses_picture_bounds_from_the_first_scale(
    album: AlbumPlayback, size: tuple[int, int], route: int
) -> None:
    published = album.run(size, route=route, layout=2)
    assert len(album.scale_history) == 2
    first_dst = album.scale_history[0][1]
    final_src, final_dst = album.scale_history[1]
    canvas_width, canvas_height, valid_x, valid_y, _, _, x, y, width, height = first_dst
    assert final_src == (canvas_width, canvas_height, valid_x + x, valid_y + y,
                         width, height, 0, 0, width, height)
    assert published == final_dst


def test_final_album_scale_keeps_stock_input(album: AlbumPlayback) -> None:
    album.run((1616, 1080), route=0, layout=2)
    assert len(album.scale_history) == 2
    assert album.scale_history[1][0] == album.scale_history[0][1]


@pytest.mark.parametrize("size", CUSTOM_SIZES)
@pytest.mark.parametrize("layout", [0, 2])
def test_album_uses_proportional_layout_for_custom_jpeg(
    album: AlbumPlayback, size: tuple[int, int], layout: int
) -> None:
    baseline = album.run(size, route=0, layout=layout)
    scaling = album.scale_history.copy()
    assert album.run(size, route=0, layout=layout, backdrop=True) == baseline
    assert album.scale_history == scaling
    assert not album.fills


def test_album_retains_fixed_backdrop_for_native_aspect(album: AlbumPlayback) -> None:
    album.run((1616, 1080), route=0, backdrop=True)
    assert len(album.scale_history) == 1
    assert album.fills == 8


@pytest.mark.parametrize("size", CUSTOM_SIZES)
def test_jdec_decodes_custom_jpegs_clean_aligned_without_margins(
    album: AlbumPlayback, size: tuple[int, int]
) -> None:
    published = album.run(size, route=0)
    assert published == album.decoded
    cw, ch, vx, vy, vw, vh, tx, ty, tw, th = published
    assert (cw, ch) == (1920, 1088)
    assert (vx, vy, tx, ty) == (0, 0, 0, 0)
    assert (vw, vh) == (tw, th)
    assert vw % 16 == 0 and vh % 8 == 0
    assert vw <= 1920 and vh <= 1080
    w, h = size
    assert abs((vw / vh) / (w / h) - 1.0) < 0.012


def test_jdec_exact_7_6_5_4_and_4k_8k_tiers(album: AlbumPlayback) -> None:
    # 7:6 (FF & SCN) must decode cleanly at x=0 with width 1264 (% 16 == 0), NOT tx=178, tw=1260
    assert album.run((5456, 4672), route=0) == (1920, 1088, 0, 0, 1264, 1080, 0, 0, 1264, 1080)
    assert album.run((1264, 1080), route=0) == (1920, 1088, 0, 0, 1264, 1080, 0, 0, 1264, 1080)
    # 5:4 (FF & SCN)
    assert album.run((5840, 4672), route=0) == (1920, 1088, 0, 0, 1344, 1080, 0, 0, 1344, 1080)
    assert album.run((1344, 1080), route=0) == (1920, 1088, 0, 0, 1344, 1080, 0, 0, 1344, 1080)
    # Stock 3:2 remains untouched
    assert album.run((7008, 4672), route=0) == (1920, 1088, 0, 0, 1616, 1080, 0, 0, 1616, 1080)
