def greet(name: str) -> str:
    prefix = "hello, "
    message = prefix + name
    return message

def main():
    s = "world"
    line = greet(s)
    print(line)
    n = 42
    print(n)