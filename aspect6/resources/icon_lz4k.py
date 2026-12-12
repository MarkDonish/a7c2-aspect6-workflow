"""Sony UXD 4 KiB F0-block LZ4K-style codec for A7C II icon banks.

Each F0 block uses an independent 4096-byte sliding window dictionary and ends
with a 0x0000 reference token. Non-final blocks emit exactly 4096 bytes.
"""

from __future__ import annotations

BLOCK_BYTES = 4096
LENGTHS = (*range(3, 17), 32, 64)


def encode_block(raw: bytes) -> bytes:
    """Encode 1..4096 raw bytes into a single F0-prefixed UXD compressed block."""
    if not 0 < len(raw) <= BLOCK_BYTES:
        raise ValueError("An icon block must contain 1..4096 output bytes")
    positions: dict[bytes, list[int]] = {}
    tokens: list[bytes] = []
    at = 0
    while at < len(raw):
        best, distance = 0, 0
        limit = min(64, len(raw) - at)
        if limit >= 3:
            for previous in reversed(positions.get(raw[at : at + 3], [])[-256:]):
                delta = at - previous
                if delta >= BLOCK_BYTES:
                    continue
                n = 3
                while n < limit and raw[previous + n] == raw[at + n]:
                    n += 1
                n = 64 if n >= 64 else 32 if n >= 32 else min(n, 16)
                if n > best:
                    best, distance = n, delta
                if best == 64:
                    break
        if best < 3:
            best = 1
            tokens.append(raw[at : at + 1])
        else:
            length_code = 15 if best == 64 else 14 if best == 32 else best - 3
            tokens.append(bytes([(length_code << 4) | (distance >> 8), distance & 0xFF]))
        for previous in range(at, at + best):
            if previous + 3 <= len(raw):
                positions.setdefault(raw[previous : previous + 3], []).append(previous)
        at += best
    tokens.append(b"\x00\x00")
    encoded = bytearray([0xF0])
    for start in range(0, len(tokens), 8):
        group = tokens[start : start + 8]
        encoded.append(sum(1 << i for i, token in enumerate(group) if len(token) == 2))
        for token in group:
            encoded.extend(token)
    if len(encoded) > BLOCK_BYTES:
        raise ValueError("Compressed block exceeds observed release profile")
    return bytes(encoded)


def encode(raw: bytes | bytearray | memoryview) -> bytes:
    """Encode a raw pixel buffer into concatenated 4 KiB F0-prefixed UXD blocks."""
    buf = bytes(raw)
    if not buf:
        raise ValueError("An icon stream cannot be empty")
    return b"".join(encode_block(buf[p : p + BLOCK_BYTES]) for p in range(0, len(buf), BLOCK_BYTES))


def decode(encoded: bytes | bytearray | memoryview) -> tuple[bytes, list[dict[str, int]]]:
    """Decode an F0-prefixed UXD stream and enforce per-block 4096-byte bounds."""
    data = bytes(encoded)
    if not data:
        raise ValueError("An icon stream cannot be empty")
    pos = 0
    output = bytearray()
    blocks: list[dict[str, int]] = []
    while pos < len(data):
        start, base = pos, len(output)
        if data[pos] != 0xF0:
            raise ValueError("Expected an F0 compressed block")
        pos += 1
        ended = False
        while not ended:
            if pos >= len(data):
                raise ValueError("Missing block end marker")
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if flags & (1 << bit):
                    if pos + 2 > len(data):
                        raise ValueError("Truncated reference")
                    a, b = data[pos : pos + 2]
                    pos += 2
                    distance = ((a & 0x0F) << 8) | b
                    if not distance:
                        if a or b or (flags >> (bit + 1)):
                            raise ValueError("Unexpected end marker/pending flags")
                        ended = True
                        break
                    length = LENGTHS[a >> 4]
                    if distance > len(output) - base:
                        raise ValueError("Reference crosses a block boundary")
                    if len(output) - base + length > BLOCK_BYTES:
                        raise ValueError("Block output exceeds 4096 bytes")
                    for _ in range(length):
                        output.append(output[-distance])
                else:
                    if pos >= len(data):
                        raise ValueError("Truncated literal")
                    if len(output) - base >= BLOCK_BYTES:
                        raise ValueError("Block output exceeds 4096 bytes")
                    output.append(data[pos])
                    pos += 1
        count = len(output) - base
        if not count or (pos < len(data) and count != BLOCK_BYTES):
            raise ValueError("Unexpected nonfinal/empty block size")
        if pos - start > BLOCK_BYTES:
            raise ValueError("Compressed block exceeds observed release profile")
        blocks.append({"offset": start, "input_bytes": pos - start, "output_bytes": count})
    return bytes(output), blocks
