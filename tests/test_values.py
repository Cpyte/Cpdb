"""decode_value unit tests with a fake read-only backend."""

import pytest

from cpdb.model import DebugValue, ValueStatus
from cpdb.values import decode_value


class FakeBackend:
    def __init__(self, mem: dict[int, bytes]):
        self.mem = {addr: data for addr, data in mem.items()}

    def read_memory(self, address, size):
        data = bytearray()
        for i in range(size):
            b = self.mem.get(address + i)
            if b is None:
                break  # region boundary: return partial prefix like /proc/mem
            data.append(b[0] if isinstance(b, bytes) else b)
        return bytes(data)


def mem_int(addr, value, size=4):
    return {addr + i: (value >> (8 * i)) & 0xFF for i in range(size)}


def test_int4():
    b = FakeBackend(mem_int(0x1000, 42, 4))
    v = decode_value(b, 0x1000, "int", size=4)
    assert v.display == "42"
    assert v.cpy_type == "int"


def test_negative_int():
    b = FakeBackend(mem_int(0x1000, -42, 4))
    v = decode_value(b, 0x1000, "i32", size=4)
    assert v.display == "-42"


def test_i64():
    b = FakeBackend(mem_int(0x1000, 2**40, 8))
    v = decode_value(b, 0x1000, "i64", size=8)
    assert v.display == str(2**40)


def test_string():
    text = b"hello world\x00"
    mem = {0x2000 + i: text[i] for i in range(len(text))}
    # slot at cell holds ptr 0x2000
    mem.update(mem_int(0x1000, 0x2000, 8))
    b = FakeBackend(mem)
    v = decode_value(b, 0x1000, "str", size=8)
    assert v.display == "'hello world'"
    assert v.raw == "hello world"


def test_string_truncated():
    text = b"x" * 2000
    mem = {0x3000 + i: text[i] for i in range(len(text))}
    mem.update(mem_int(0x1000, 0x3000, 8))
    b = FakeBackend(mem)
    v = decode_value(b, 0x1000, "str", size=8)
    assert v.display.endswith("…'")


def test_unreadable_memory():
    v = decode_value(FakeBackend({}), 0x9999, "int", size=4)
    assert v.status == ValueStatus.ERROR


def test_null_string():
    mem = mem_int(0x1000, 0, 8)
    v = decode_value(FakeBackend(mem), 0x1000, "str", size=8)
    assert v.display == "''"


def test_opaque_ptr():
    v = decode_value(
        FakeBackend(mem_int(0x1000, 0xDEADBEEF, 8)), 0x1000, "bigint", size=8
    )
    assert "0xdeadbeef" in v.display.lower()


def test_decode_large_int_size_clamped():
    """Fuzz regression: a huge caller-supplied size for an int-like type used
    to build a gigantic arbitrary-precision int and blow Python 3.11+'s
    4300-digit int->str guard (ValueError on display)."""
    backend = FakeBackend(mem_int(0x100, 1, size=8))
    v = decode_value(backend, 0x100, "int", size=1 << 16)
    assert v.cpy_type == "int"
    assert v.raw == 1
    assert v.display == "1"


def test_decode_int_sets_raw():
    v = decode_value(FakeBackend(mem_int(0x200, 42)), 0x200, "int")
    assert v.raw == 42
    assert v.display == "42"


def test_double_decoded_as_float():
    """cpyte lowers both `float` and `double` to an 8-byte LLVM double."""
    import struct

    mem = {0x400 + i: b for i, b in enumerate(struct.pack("<d", -2.5))}
    v = decode_value(FakeBackend(mem), 0x400, "float", size=8)
    assert v.raw == -2.5
    assert v.display == "-2.5"


def test_float32_decoded_as_float():
    import struct

    mem = {0x500 + i: b for i, b in enumerate(struct.pack("<f", 1.25))}
    v = decode_value(FakeBackend(mem), 0x500, "float32", size=4)
    assert v.raw == 1.25
    assert v.display == "1.25"


def test_unsigned_int_not_negative():
    v = decode_value(FakeBackend(mem_int(0x600, 2**32 - 1, 8)), 0x600, "uint64", size=8)
    assert v.raw == 2**32 - 1
    assert v.display == str(2**32 - 1)
