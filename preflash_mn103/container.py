"""The update file container: blocks, their checksums and nested sub-blocks.

An update file is a run of blocks. Each block is a 32-byte header, an obscured payload and a 32-byte trailer. The
trailer repeats the header, and its last word makes the 32-bit sum of header, plain payload and trailer zero.

This module only reads. It has no way to write a block back, so nothing here can make a file a camera would accept.
"""
import struct

import numpy as np

MAGIC = b'OE\x13\x70'
BLOCK0 = 0x40780000          # flash address of the main program block (block0)
# inside each 16-byte group the payload bytes are inverted and moved by this fixed table
SHUFFLE = {0: [2, 0, 3, 1], 4: [1, 3, 0, 2], 8: [3, 2, 1, 0], 12: [2, 0, 1, 3]}


def decode(buf):
    """plain payload of one block"""
    b = (~np.frombuffer(buf, np.uint8)).reshape(-1, 16)
    out = np.empty_like(b)
    for base, p in SHUFFLE.items():
        for j in range(4):
            out[:, base + p[j]] = b[:, base + j]
    return out.tobytes()


def sum32(buf):
    return int(np.frombuffer(buf, '<u4').astype(np.uint64).sum()) & 0xffffffff


def parse(data):
    """(blocks, problems). A block is a dict: addr, size, version, type, id, header, trailer, payload (plain)."""
    blocks, problems, off = [], [], 0
    while off < len(data):
        h = data[off:off + 32]
        if h[:4] != MAGIC:
            problems.append(f'no block header at file offset {off:#x}')
            break
        f = struct.unpack('<8I', h)
        size = f[3]
        if size % 16 or off + 64 + size > len(data):
            problems.append(f'block at file offset {off:#x}: size {size:#x} is not a multiple of 16 or runs past the end')
            break
        t = data[off + 32 + size:off + 64 + size]
        payload = decode(data[off + 32:off + 32 + size])
        if t[:28] != h[:28]:
            problems.append(f'block {f[2]:#010x}: trailer differs from header')
        if sum32(h + payload + t):
            problems.append(f'block {f[2]:#010x}: checksum wrong')
        blocks.append(dict(addr=f[2], size=size, version=f[4], type=f[5], id=f[6], header=h, trailer=t, payload=payload))
        off += 64 + size
    return blocks, problems


def key(b):
    return (b['addr'], b['type'], b['id'], b['size'], b['version'])


def nested_problems(blocks):
    """sub-blocks inside a block payload that carry a checksum must sum to zero too: the camera's own update check
    looks only at the outer blocks"""
    out = []
    for b in blocks:
        pl = b['payload']
        j = pl.find(MAGIC)
        while j != -1 and j + 32 <= len(pl):
            f = struct.unpack('<8I', pl[j:j + 32])
            k = j + 32 + f[3]
            if f[3] % 16 or k + 32 > len(pl) or pl[k:k + 4] != MAGIC:
                break
            if struct.unpack_from('<I', pl, k + 28)[0] and sum32(pl[j:k + 32]):
                out.append(f'block {b["addr"]:#010x}: sub-block at payload +{j:#x} (address {f[2]:#010x}) has a wrong checksum')
            j = pl.find(MAGIC, k + 32)
    return out


def block0(blocks):
    return next((b['payload'] for b in blocks if b['addr'] == BLOCK0), None)
