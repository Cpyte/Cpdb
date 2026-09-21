def fib(n: int) -> int:
    if n < 2:
        return n
    a = fib(n - 1)
    b = fib(n - 2)
    return a + b

def main():
    result = fib(3)
    print(result)
