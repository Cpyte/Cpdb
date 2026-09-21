"""ELF64 symbol-parser tests.

The parser (``cpdb.backends.ptrace._parse_elf_symbols`` / ``_first_load_vaddr``)
is backend-agnostic and testable on any host; we build a real ELF64 object with
``clang -target x86_64-unknown-linux-gnu`` when a clang is available.
"""

import os
import shutil
import subprocess

import pytest

from cpdb.backends.ptrace import (
    _first_load_vaddr,
    _parse_elf_bytes,
    _parse_elf_symbols,
)

FIXTURE_C = """\
int cpdbd_node = 0;
int cpdbd_box_main[4];
void cpdbd_t_1(void) {}
void cpdbd_t_2(void) {}
int main(void) { cpdbd_t_1(); cpdbd_t_2(); return cpdbd_node; }
"""


def _build_elf(tmp_path):
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang not available")
    src = tmp_path / "t.c"
    src.write_text(FIXTURE_C)
    obj = tmp_path / "t.o"
    cmd = [clang, "-target", "x86_64-unknown-linux-gnu", "-c", str(src), "-o", str(obj)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"clang cannot emit ELF: {r.stderr.strip()}")
    return str(obj)


def test_symbols_found(tmp_path):
    obj = _build_elf(tmp_path)
    syms = _parse_elf_symbols(obj)
    assert isinstance(syms, dict)
    assert "cpdbd_node" in syms
    assert "cpdbd_t_1" in syms
    assert "cpdbd_t_2" in syms
    assert "main" in syms


def test_unknown_binary_returned_empty():
    assert _parse_elf_symbols("/nonexistent") == {}
    assert _parse_elf_symbols(__file__) == {}


def test_first_load_vaddr_returns_zero_for_object(tmp_path):
    obj = _build_elf(tmp_path)
    assert _first_load_vaddr(obj) == 0


def test_garbage_first_load_vaddr():
    assert _first_load_vaddr("/nonexistent") == 0


def test_malformed_elf_bytes_never_raise():
    """Fuzz regression: header fields drive unbounded unpack offsets, so any
    malformed/mutated ELF must fail soft (return {}) instead of raising
    struct.error / IndexError."""
    import random

    from cpdb.backends.ptrace import _parse_elf_bytes

    rng = random.Random(7)
    base = None
    obj = None
    clang = shutil.which("clang")
    if clang is not None:
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "t.c")
            with open(src, "w") as f:
                f.write("int cpdbd_node=0; int main(void){return cpdbd_node;}\n")
            o = os.path.join(d, "t.o")
            r = subprocess.run(
                [clang, "-target", "x86_64-unknown-linux-gnu", "-c", src, "-o", o],
                capture_output=True,
            )
            if r.returncode == 0:
                with open(o, "rb") as f:
                    base = f.read()
    for _ in range(300):
        if base is not None and rng.random() < 0.7:
            data = bytearray(base)
            for _ in range(rng.randint(1, 6)):
                pos = rng.randrange(len(data))
                if rng.random() < 0.5:
                    data[pos] = rng.randrange(256)
                else:
                    data[pos : pos + rng.randint(1, 8)] = rng.randbytes(
                        rng.randint(1, 8)
                    )
            if rng.random() < 0.2:
                data = data[: rng.randrange(len(data) + 16)]
            data = bytes(data)
        else:
            data = rng.randbytes(rng.randrange(0, 256))
        got = _parse_elf_bytes(data)
        assert isinstance(got, dict)
        for k, v in got.items():
            assert isinstance(k, str)
            assert isinstance(v, int)
