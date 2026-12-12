"""Hex Bit-Field & Struct Payload Inspector for raw BLE advertisement and GATT bytes."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import math
import struct
from typing import Any
import zlib

from ble_core.validation import MAX_HEX_INSPECT_BYTES, validate_hex_input


def crc16_ccitt_false(raw: bytes) -> int:
    """Return CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) for firmware fields."""
    crc = 0xFFFF
    for byte in raw:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _checksum_summary(raw: bytes) -> dict[str, str]:
    xor_value = 0
    for byte in raw:
        xor_value ^= byte
    return {
        "crc32": f"0x{zlib.crc32(raw) & 0xFFFFFFFF:08X}",
        "crc16_ccitt_false": f"0x{crc16_ccitt_false(raw):04X}",
        "sum8": f"0x{sum(raw) & 0xFF:02X}",
        "xor8": f"0x{xor_value:02X}",
    }


def inspect_hex_payload(hex_input: str) -> dict[str, Any]:
    """Decode any raw hex string into ASCII, bitfields, signed/unsigned ints, floats, and timestamps."""
    cleaned = (
        validate_hex_input(hex_input)
        .lower()
        .replace("0x", "")
        .replace(" ", "")
        .replace(":", "")
        .replace("-", "")
    )
    if not cleaned:
        raise ValueError("Chuỗi Hex trống.")
    if len(cleaned) % 2 != 0:
        raise ValueError("Chuỗi Hex phải có số ký tự chẵn (mỗi byte gồm 2 ký tự hex).")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("Chuỗi Hex không hợp lệ.") from exc
    if len(raw) > MAX_HEX_INSPECT_BYTES:
        raise ValueError(f"Chuỗi Hex vượt quá giới hạn {MAX_HEX_INSPECT_BYTES} bytes.")

    ascii_view = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw)
    spaced_hex = " ".join(f"{b:02X}" for b in raw)
    binary_bytes = [
        {
            "offset": idx,
            "hex": f"0x{b:02X}",
            "uint8": b,
            "int8": b - 256 if b >= 128 else b,
            "bits": f"{b:08b}",
            "ascii": chr(b) if 32 <= b <= 126 else ".",
        }
        for idx, b in enumerate(raw[:24])
    ]

    scalars: dict[str, Any] = {}
    if len(raw) >= 2:
        scalars["uint16_le"] = int.from_bytes(raw[:2], "little", signed=False)
        scalars["int16_le"] = int.from_bytes(raw[:2], "little", signed=True)
        scalars["uint16_be"] = int.from_bytes(raw[:2], "big", signed=False)
        scalars["int16_be"] = int.from_bytes(raw[:2], "big", signed=True)

    if len(raw) >= 4:
        u32_le = int.from_bytes(raw[:4], "little", signed=False)
        u32_be = int.from_bytes(raw[:4], "big", signed=False)
        scalars["uint32_le"] = u32_le
        scalars["int32_le"] = int.from_bytes(raw[:4], "little", signed=True)
        scalars["uint32_be"] = u32_be
        scalars["int32_be"] = int.from_bytes(raw[:4], "big", signed=True)

        f_le = struct.unpack("<f", raw[:4])[0]
        f_be = struct.unpack(">f", raw[:4])[0]
        scalars["float32_le"] = round(f_le, 6) if math.isfinite(f_le) else str(f_le)
        scalars["float32_be"] = round(f_be, 6) if math.isfinite(f_be) else str(f_be)

        for label, ts_val in (("unix_le", u32_le), ("unix_be", u32_be)):
            if 1577836800 <= ts_val <= 2051222400:  # 2020-01-01 to 2035-01-01
                dt = datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                )
                scalars[label] = dt

    if len(raw) >= 8:
        scalars["uint64_le"] = int.from_bytes(raw[:8], "little", signed=False)
        scalars["uint64_be"] = int.from_bytes(raw[:8], "big", signed=False)

    utf16_text = raw.decode("utf-16-le", errors="ignore").strip("\x00")
    utf16_readable = bool(utf16_text) and all(32 <= ord(ch) <= 126 for ch in utf16_text)

    return {
        "length": len(raw),
        "hex": spaced_hex,
        "compact_hex": f"0x{raw.hex()}",
        "ascii": ascii_view,
        "base64": base64.b64encode(raw).decode("ascii"),
        "utf16le": utf16_text if utf16_readable else None,
        "checksums": _checksum_summary(raw),
        "bytes": binary_bytes,
        "scalars": scalars,
    }
