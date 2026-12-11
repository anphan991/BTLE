"""Hex Bit-Field & Struct Payload Inspector for raw BLE advertisement and GATT bytes."""

from __future__ import annotations

from datetime import datetime, timezone
import math
import struct
from typing import Any

from ble_core.validation import MAX_HEX_INSPECT_BYTES, validate_hex_input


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

    return {
        "length": len(raw),
        "hex": spaced_hex,
        "compact_hex": f"0x{raw.hex()}",
        "ascii": ascii_view,
        "bytes": binary_bytes,
        "scalars": scalars,
    }
