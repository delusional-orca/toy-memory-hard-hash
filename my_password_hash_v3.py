"""Blocks are powers g^i mod p with a cycle of about 40,000. NOT for real passwords."""
import hashlib
import math
import secrets
import time

N = 2 ** 16


def is_prime(n):
    return n > 1 and all(n % d for d in range(2, math.isqrt(n) + 1))


def order(g, p):
    value, k = g, 1
    while value != 1:
        value, k = value * g % p, k + 1
    return k


p = next(n for n in range(40001, 50000) if is_prime(n))
g = next(g for g in range(2, p) if order(g, p) == p - 1)


def H(data):
    return hashlib.sha256(data).digest()


def run(password, salt, store):
    start = H(len(salt).to_bytes(4, "big") + salt + password)
    offset = int.from_bytes(start, "big") % (p - 1)
    memory = [pow(g, offset + i, p) for i in range(N)] if store else None
    block = start
    for i in range(N):
        part = block[:8] if i % 2 == 0 else block[-8:]
        j = int.from_bytes(part, "big") % N
        item = memory[j] if store else pow(g, offset + j, p)
        block = H(block + item.to_bytes(4, "big"))
    distinct = len(set(memory)) if store else 0
    return block, distinct


salt = secrets.token_bytes(16)
results = {}
for store in (True, False):
    t = time.perf_counter()
    results[store], distinct = run(b"secret123", salt, store)
    label = "full list" if store else "no list  "
    print(f"{label} time: {time.perf_counter() - t:.2f}s", f"| distinct blocks: {distinct}" if store else "")
print(f"p={p} g={g} cycle={order(g, p)}")
print("same answer with no list:", results[True] == results[False])
