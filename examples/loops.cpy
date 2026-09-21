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