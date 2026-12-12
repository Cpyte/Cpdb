"""Native-memory -> CPyte value rendering.

The instrumentation contract gives each live local an address (the alloca the
debug-box slot points to) and a best-effort CPyte type name recorded by the
emitter. This module translates a raw cell into a ``DebugValue``:
    int/i32            4-byte signed
    bool/char/i8       1-byte signed
    i64/int64/long     8-byte signed
    float/double       IEEE 754 (8 bytes; float32/f32 use 4)
    str/string         8-byte ptr to a NUL-terminated C string
    anything else      best-effort tag/hex (list, dict, bigint, dynamic...)
"""

from __future__ import annotations

import struct

from cpdb.model import DebugValue, ValueStatus

_STRLIKE = ("str", "string", "charptr", "char*", "str*", "u8")
_DYNAMIC = ("dynamic", "dyn", "var")
_FLOAT32 = ("float32", "f32")
_FLOAT64 = ("float", "double", "float64", "f64")
_UNSIGNED_INT = (
    "uint8", "uint16", "uint32", "uint64", "unsigned",
    "u8", "u16", "u32", "u64",
)

_MAX_STRING = 1024


def decode_value(
    backend, cell: int, cpy_type: str, size: int | None = None
) -> DebugValue:
    """Decode the value stored *at* ``cell`` for a local of type ``cpy_type``.

    ``cell`` must be the address of the local's storage (as handed out by the
    debug-box). Returns an AVAILABLE/ERROR ``DebugValue``.
    """
    t = (cpy_type or "").lower()
    size = size or _size_for(t)
    # int-like CPyte types are at most 64-bit; a caller-supplied larger size
    # would let int.from_bytes build a gigantic arbitrary int and trip
    # Python 3.11+'s 4300-digit int->str guard on display.
    if _is_int_like(t) or _is_float_like(t):
        size = min(size, 8)
    raw = _read(backend, cell, size)
    if raw is None:
        return DebugValue(
            display="<unreadable>",
            cpy_type=cpy_type,
            status=ValueStatus.ERROR,
            address=cell,
        )

    if _is_float_like(t):
        width = 4 if t in _FLOAT32 or size == 4 else 8
        try:
            val = struct.unpack("<f" if width == 4 else "<d", raw[:width])[0]
        except struct.error:
            return DebugValue(
                display="<unreadable>",
                cpy_type=cpy_type,
                status=ValueStatus.ERROR,
                address=cell,
            )
        return DebugValue(
            display=str(val), cpy_type=cpy_type or "float", raw=val, address=cell
        )

    if _is_int_like(t):
        val = int.from_bytes(raw, "little", signed=t not in _UNSIGNED_INT)
        return DebugValue(
            display=str(val), cpy_type=cpy_type or "int", raw=val, address=cell
        )

    if _is_str_like(t):
        return _decode_string(backend, cell, raw, cpy_type)

    if _is_dynamic(t):
        return _decode_dynamic(backend, cell, cpy_type)

    # unknown: show the pointer / opaque bytes
    if size == 8:
        ptr = int.from_bytes(raw, "little")
        return DebugValue(
            display=f"<{cpy_type or 'ptr'} 0x{ptr:x}>",
            cpy_type=cpy_type,
            raw=ptr,
            address=cell,
        )
    return DebugValue(
        display=hex(int.from_bytes(raw, "little")),
        cpy_type=cpy_type,
        raw=int.from_bytes(raw, "little"),
        address=cell,
    )


def _decode_string(backend, cell: int, size_raw: bytes, cpy_type: str) -> DebugValue:
    ptr = int.from_bytes(size_raw, "little")
    if ptr == 0:
        return DebugValue(display="''", cpy_type="str", address=cell)
    chunk = _read_partial(backend, ptr, _MAX_STRING) or _read_partial(backend, ptr, 64)
    if chunk is None:
        return DebugValue(
            display="<unreadable>",
            cpy_type="str",
            status=ValueStatus.ERROR,
            address=ptr,
        )
    end = chunk.find(b"\x00")
    text = chunk[: end if end >= 0 else len(chunk)].decode("utf-8", "replace")
    truncated = end < 0
    return DebugValue(
        display="'" + text + ("…" if truncated else "") + "'",
        cpy_type=cpy_type or "str",
        raw=text,
        address=ptr,
    )


def _decode_dynamic(backend, cell: int, cpy_type: str) -> DebugValue:
    """Dynamic vars hold an i8* that is either 0/undef or a DYN value.

    Best-effort: if the pointer dereferences to a NUL-terminated string it is
    shown quoted; otherwise we show the pointer, which is at least stable for
    the user to reason about until DYN-tag decoding lands.
    """
    raw = _read(backend, cell, 8)
    if raw is None:
        return DebugValue(
            display="<dynamic?>",
            cpy_type="dynamic",
            status=ValueStatus.ERROR,
            address=cell,
        )
    ptr = int.from_bytes(raw, "little")
    if ptr == 0:
        return DebugValue(display="None", cpy_type="dynamic", address=cell)
    chunk = _read(backend, ptr, 64)
    display = f"<dynamic 0x{ptr:x}>"
    if chunk:
        end = chunk.find(b"\x00")
        if end > 0 and all(32 <= b < 127 for b in chunk[:end]):
            display = "'" + chunk[:end].decode("utf-8", "replace") + "'"
    return DebugValue(
        display=display, cpy_type=cpy_type or "dynamic", raw=ptr, address=cell
    )


def _read(backend, address: int, size: int) -> bytes | None:
    if not address or size <= 0:
        return None
    try:
        data = backend.read_memory(address, size)
    except Exception:
        return None
    if data is None:
        return None
    data = bytes(data)
    if len(data) < size:
        return None
    return data[:size]


def _read_partial(backend, address: int, size: int) -> bytes | None:
    """Return whatever bytes the backend gives us (even if short), or None."""
    if not address or size <= 0:
        return None
    try:
        data = backend.read_memory(address, size)
    except Exception:
        return None
    if data is None:
        return None
    data = bytes(data)
    return data or None


def _size_for(cpy_type: str) -> int:
    t = (cpy_type or "").lower()
    if t in ("bool", "char", "i8", "int8"):
        return 1
    if t in ("i16", "int16", "uint16"):
        return 2
    if t in ("float32", "f32"):
        return 4
    if t in ("i64", "int64", "long") or t.endswith("int64"):
        return 8
    if _is_int_like(t):
        return 4
    return 8  # pointers/doubles/dynamic values


def _is_float_like(t: str) -> bool:
    return t in _FLOAT32 or t in _FLOAT64


def _is_int_like(t: str) -> bool:
    if not t or _is_str_like(t) or _is_dynamic(t) or _is_float_like(t):
        return False
    if t in ("bigint", "ptr", "void") or t.endswith("*"):
        return False
    return t in (
        "int",
        "i8", "i16", "i32", "int8", "int16", "int32",
        "uint8", "uint16", "uint32", "uint64", "unsigned",
        "bool",
        "char",
        "i64",
        "int64",
        "long",
    ) or t.endswith("int64")


def _is_str_like(t: str) -> bool:
    return any(k in t for k in _STRLIKE)


def _is_dynamic(t: str) -> bool:
    return any(k in t for k in _DYNAMIC)
