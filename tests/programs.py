"""Shared fixtures: the program source texts used by cpdb tests."""

FIB_SRC = """\
def fib(n: int) -> int:
    if n < 2:
        return n
    a = fib(n - 1)
    b = fib(n - 2)
    return a + b

def main():
    result = fib(10)
    print(result)
"""

LOOPS_SRC = """\
def factorial(n: int) -> int:
    result = 1
    while n > 1:
        result = result * n
        n = n - 1
    return result

def main():
    total = 0
    i = 0
    while i < 5:
        x = factorial(i + 1)
        total = total + x
        i = i + 1
        if i == 3:
            total = total + 100
    print(total)

for j in [1, 2, 3]:
    print(j)
"""

IO_SRC = """\
def main():
    n = input()
    print(n + 1)
"""

TRACE_SRC = """\
def main():
    x = 4
    y = 0
    if x > 2:
        y = 7
    else:
        y = 1
    print(y)
"""

REUSE_SRC = """\
def mul(a: int, b: int) -> int:
    return a * b

def main():
    x = 10
    x = x + 5
    y = 3
    if x > y:
        z = x
    else:
        z = 0
    result = mul(x, y)
    print(result)
"""

RECURSION_SRC = """\
def fib(n: int) -> int:
    if n < 2:
        return n
    return fib(n - 1) + fib(n - 2)

def main():
    result = fib(5)
    print(result)
"""
