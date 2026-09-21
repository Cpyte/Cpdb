"""Quick probabilistic fuzz harness for cpdb.

A handful of cheap fuzzers over the pure parse surfaces, plus one driver that
hammers a REAL lldb session (build fib once, then issue randomized debugger
commands until the budget is spent). Anything that raises unexpectedly (or
stalls past a per-command timeout) is reported as a finding; the harness keeps
going so a single bug doesn't mask the next.

Run:
    PYTHONPATH=$PWD python tools/fuzz.py [--iter N] [--seed S] [--no-session]
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FINDINGS: list[str] = []
_PASS = 0


def report(fuzz: str, seed: int, exc: BaseException) -> None:
    FINDINGS.append(f"[{fuzz}] seed {seed}: {type(exc).__name__}: {exc}")


def guard(fuzz: str, seed: int, fn, *args, **kwargs):
    global _PASS
    try:
        fn(*args, **kwargs)
        _PASS += 1
        return None
    except BaseException as e:  # noqa: BLE001 - this is the whole point
        report(fuzz, seed, e)
        return e


# --------------------------------------------------------------------------
# 1. ELF64 symbol parser (random + mutated real ELF)
# --------------------------------------------------------------------------
def _real_elf() -> bytes | None:
    clang = shutil.which("clang")
    if clang is None:
        return None
    home = tempfile.mkdtemp(prefix="fuzz-elf-")
    src = os.path.join(home, "t.c")
    obj = os.path.join(home, "t.o")
    with open(src, "w") as f:
        f.write(
            "int cpdbd_node = 0;\n"
            "int cpdbd_box_main[4];\n"
            "void cpdbd_t_1(void) {}\n"
            "int main(void) { cpdbd_t_1(); return cpdbd_node; }\n"
        )
    r = subprocess.run(
        [clang, "-target", "x86_64-unknown-linux-gnu", "-c", src, "-o", obj],
        capture_output=True,
    )
    if r.returncode != 0:
        return None
    with open(obj, "rb") as f:
        return f.read()


def fuzz_elf(rng: random.Random, iters: int) -> None:
    from cpdb.backends.ptrace import _parse_elf_bytes

    base = _real_elf()
    for i in range(iters):
        if base is not None and rng.random() < 0.6:
            data = bytearray(base)
            for _ in range(rng.randint(1, 6)):
                op = rng.random()
                pos = rng.randrange(len(data))
                if op < 0.5:
                    data[pos] = rng.randrange(256)
                elif op < 0.8:
                    data[pos : pos + rng.randint(1, 8)] = rng.randbytes(
                        rng.randint(1, 8)
                    )
                else:
                    data[pos : pos + 1] = b""
            if rng.random() < 0.2:
                data = data[: rng.randrange(len(data) + 16)]
            data = bytes(data)
        else:
            data = rng.randbytes(rng.randrange(0, 256))
        guard("elf", i, _parse_elf_bytes, data)


# --------------------------------------------------------------------------
# 2. lldb backtrace parser (random line soup)
# --------------------------------------------------------------------------
_FRAME_TMPL = [
    "frame #{d}: 0x{addr:x} fib`fib_dbg`fib + {off}",
    "frame #{d}: 0x{addr:x} fib_dbg`cpdbd_t_{nid} + 68",
    "frame #{d}: 0x{addr:x} libsystem_kernel.dylib`__read_nocancel",
    "frame #{d}: 0x{addr:x} dyld`start",
    "   frame #{d}: 0x{addr:x} fib_dbg`main + {off}",
]


def fuzz_backtrace(rng: random.Random, iters: int, parse_backtrace) -> None:
    toks = ["fib", "main", "cpdbd_t_1", "cpdbd_t_999", "?", "`", "0x0"]
    for i in range(iters):
        lines = []
        for _ in range(rng.randint(0, 12)):
            if rng.random() < 0.7:
                t = rng.choice(_FRAME_TMPL)
                lines.append(
                    t.format(
                        d=rng.randrange(0, 2**40),
                        addr=rng.randrange(0, 2**64),
                        nid=rng.randrange(0, 2**20),
                        off=rng.choice([68, 12, 0, -8]),
                    )
                )
            else:
                lines.append("".join(rng.choices(toks + [""], k=rng.randint(1, 6))))
        guard("backtrace", i, parse_backtrace, lines, lambda s: len(s) % 3)


# --------------------------------------------------------------------------
# 3. breakpoint spec parser
# --------------------------------------------------------------------------
def fuzz_bp_spec(rng: random.Random, iters: int):
    from cpdb.gui.app import parse_breakpoint_spec

    for i in range(iters):
        n = rng.randint(1, 16)
        spec = "".join(
            rng.choice(
                "file.cpy:12 fib.cpy x : -3 0 1 9 * + ½ ü 🦆 "
            )
            for _ in range(n)
        )
        guard("bp_spec", i, parse_breakpoint_spec, spec, "fib.cpy")


# --------------------------------------------------------------------------
# 4. sidecar JSON load + step lookup
# --------------------------------------------------------------------------
def fuzz_sidecar(rng: random.Random, iters: int, sidecar_cls):
    home = tempfile.mkdtemp(prefix="fuzz-sidecar-")
    for i in range(iters):
        obj = {
            "functions": [
                {"name": n, "funcdef_nid": rng.randrange(-10, 10)}
                for n in rng.sample(["main", "fib", "mul", "x"], rng.randint(0, 4))
            ],
            "steps": [
                {
                    "nid": rng.randrange(-100, 100),
                    "kind": rng.choice(["If", "While", "For", "Assign", "Print"]),
                    "line": rng.randrange(-3, 500),
                }
                for _ in range(rng.randint(0, 20))
            ],
            "boxes": {
                fn: [
                    {"name": f"v{k}", "type": "int", "size": 4}
                    for k in range(rng.randint(0, 6))
                ]
                for fn in ["main", "fib"]
            },
        }
        if rng.random() < 0.4:
            data = rng.choice(
                [b"{", b"[", b"", b"\x00\xff", b'{"steps":}', b'"str"', b"null", b"1"]
            )
        else:
            data = json.dumps(obj).encode()
        path = os.path.join(home, "s.json")
        with open(path, "wb") as f:
            f.write(data)
        s = sidecar_cls(path)
        try:
            s.load()
        except json.JSONDecodeError:
            continue  # invalid JSON is expected input behaviour
        except BaseException as e:  # noqa: BLE001
            report("sidecar.load", i, e)
        guard("sidecar.step", i, s.step, rng.randrange(-200, 200))
        guard("sidecar.boxes", i, s.boxes, rng.choice(["main", "fib", ""]))
    shutil.rmtree(home, ignore_errors=True)


# --------------------------------------------------------------------------
# 5. decode_value against a fake memory backend
# --------------------------------------------------------------------------
class _FakeBackend:
    def __init__(self, rng):
        self.rng = rng

    def read_memory(self, addr, size):
        if self.rng.random() < 0.08:
            return None
        if self.rng.random() < 0.05:
            raise OSError("boom")
        return self.rng.randbytes(min(size, 4096))


_TYPES = [
    "int", "i32", "bool", "char", "float", "i64", "long", "double",
    "str", "string", "u8", "dynamic", "dyn", "var", "ptr", "bigint",
    "void", "llvm.*", "list<int>", "", " int ", "INT", "char*", "charptr",
    "some[]type", "½", "",
]


def fuzz_decode(rng: random.Random, iters: int):
    from cpdb.values import decode_value

    for i in range(iters):
        guard(
            "decode",
            i,
            decode_value,
            _FakeBackend(rng),
            rng.randrange(0, 2**48),
            rng.choice(_TYPES),
            rng.choice([None, 0, -3, 1, 4, 8, 64, 4096, 2**20]),
        )


# --------------------------------------------------------------------------
# 6. real-session driver (lldb) — randomized debugger commands
# --------------------------------------------------------------------------
def fuzz_session(rng: random.Random, iters: int):
    from cpdb.compiler import debug_build
    from cpdb.session import CPDBSession, Sidecar
    from cpdb.traverse import TraversalEngine
    from cpdb.backends.lldb import LLDBBackend
    from tests.programs import FIB_SRC

    home = tempfile.mkdtemp(prefix="fuzz-sess-")
    src = os.path.join(home, "fib.cpy")
    with open(src, "w") as f:
        f.write(FIB_SRC)
    res = debug_build(src, output=os.path.join(home, "fib_dbg"))
    sidecar = Sidecar(res.metadata_path)
    sidecar.load()
    s = CPDBSession(LLDBBackend(), sidecar, model=res.model)
    s.traversal = TraversalEngine(res.model)
    s.launch(res.binary, timeout=30)

    lines = sorted({st.get("line", 0) for st in sidecar.load().get("steps", [])})
    exprs = ["n", "n + 1", "n * 2", "x", "len(main)", "main", "1//0", "n ** n", ""]
    upgrades = 0
    slow: list[tuple[int, str, float]] = []
    for i in range(iters):
        if rng.random() < 0.03 and upgrades < 3:
            s.restart(res.binary, timeout=30)
            upgrades += 1
            continue
        move = rng.random()
        t0 = time.monotonic()
        try:
            if move < 0.40:
                ev = s.step_over(timeout=20)
                who = "step_over"
            elif move < 0.55:
                ev = s.step_into(timeout=20)
                who = "step_into"
            elif move < 0.68:
                ev = s.step_out(timeout=20)
                who = "step_out"
            elif move < 0.78:
                line = rng.choice(lines + [0, 1, 9999, -5])
                s.continue_to_line(src, line)
                who = f"continue_to_line:{line}"
            elif move < 0.86:
                s.add_source_breakpoint(src, rng.choice(lines + [0, 3, 9999]))
                who = "add_source_breakpoint"
            elif move < 0.92:
                s.watch([rng.choice(exprs)])
                who = "watch"
            elif move < 0.96:
                s.read_frame_locals(rng.randrange(-3, 12))
                who = "read_frame_locals"
            else:
                acc = rng.choice(
                    [
                        s.read_locals, s.call_stack, s.recursion_tree, s.insight,
                        s.variable_history, s.decision_trail, s.call_ledger,
                        s.function_ledger,
                    ]
                )
                if acc is s.variable_history:
                    acc(rng.choice(["main", "fib", "mul"]))
                else:
                    acc()
                who = "ledger/stack reads"
        except BaseException as e:  # noqa: BLE001
            report("session", i, e)
        dt = time.monotonic() - t0
        if dt > 5:
            slow.append((i, who, round(dt, 1)))
            report("session-stall", i, TimeoutError(f"{who} took {dt:.1f}s"))
    print(f"  session: {iters} actions, {len(slow)} slow (>5s): "
          f"{[(w, d) for _, w, d in slow[:6]]}", file=sys.stderr)
    try:
        s.kill()
    except Exception:
        pass
    shutil.rmtree(home, ignore_errors=True)


# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iter", type=int, default=4000)
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=0xC0FFEE)
    ap.add_argument("--no-session", action="store_true")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    t0 = time.monotonic()

    if shutil.which("clang"):
        fuzz_elf(rng, args.iter)
    else:
        print("(clang missing; skipping ELF fuzzer)")

    from cpdb.session import parse_backtrace

    fuzz_backtrace(rng, max(1, args.iter // 4), parse_backtrace)

    fuzz_bp_spec(rng, max(1, args.iter // 4))

    from cpdb.session import Sidecar

    fuzz_sidecar(rng, max(1, args.iter // 4), Sidecar)

    fuzz_decode(rng, max(1, args.iter // 2))

    if args.no_session:
        print("(session driver skipped)")
    elif shutil.which("lldb"):
        fuzz_session(rng, max(20, min(600, args.iter)))
    else:
        print("(lldb missing; skipping session driver)")

    print(f"\nfuzz ok: {_PASS} calls without raise, "
          f"findings={len(FINDINGS)} in {time.monotonic() - t0:.1f}s")
    for f in FINDINGS[:50]:
        print("  ", f)
    if len(FINDINGS) > 50:
        print(f"   … and {len(FINDINGS) - 50} more")
    return 1 if FINDINGS else 0


if __name__ == "__main__":
    raise SystemExit(main())