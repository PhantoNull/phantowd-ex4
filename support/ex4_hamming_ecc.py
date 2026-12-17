# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Read-only comparison with the source-derived EX4 Linux NAND ECC profile."""

STEP_BYTES = 256
PAGE_BYTES = 2048
OOB_BYTES = 64
ECC_OFFSET = 40


def address_mask(address_bit):
    return sum(1 << position for position in range(STEP_BYTES * 8)
               if position & (1 << address_bit))


# Bit addresses 3 through 10 select the eight byte-coordinate parity pairs.
# Addresses 0 through 2 select the bit-coordinate pairs in the third byte.
PARITY_MASKS = tuple(
    (2 * (bit - 3) if bit >= 3 else 18 + 2 * bit, address_mask(bit))
    for bit in range(11)
)


def hamming_256(data):
    """Return three Hamming bytes in Linux's non-SmartMedia ordering."""
    if len(data) != STEP_BYTES:
        raise ValueError("the Hamming reference requires a 256-byte data step")
    word = int.from_bytes(data, "little")
    odd = word.bit_count() & 1
    code = 0xffffff
    for shift, mask in PARITY_MASKS:
        upper = (word & mask).bit_count() & 1
        lower = odd ^ upper
        code ^= (lower | (upper << 1)) << shift
    return bytes(((code >> 8) & 0xff, code & 0xff, code >> 16))


def page_status(data, oob):
    """Classify a complete raw page without locating or correcting bit errors."""
    if len(data) != PAGE_BYTES or len(oob) != OOB_BYTES:
        raise ValueError("the EX4 reference requires 2048 data and 64 spare bytes")
    if data == bytes([255]) * PAGE_BYTES and oob == bytes([255]) * OOB_BYTES:
        return "all_ff_pages"
    expected = b"".join(hamming_256(data[offset:offset + STEP_BYTES])
                        for offset in range(0, PAGE_BYTES, STEP_BYTES))
    return "matching_pages" if expected == oob[ECC_OFFSET:] else "different_pages"
