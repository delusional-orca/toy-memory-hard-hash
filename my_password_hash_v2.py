"""Two alternating rules, both mod N. Experimental, NOT for real passwords."""
import hashlib
import secrets
import time

N = 2 ** 16


def H(data):
    return hashlib.sha256(data).digest()


def run(password, salt, gap=1):
    """gap=1 stores every block. gap=2 stores every second block and rebuilds the rest."""
    block = H(len(salt).to_bytes(4, "big") + salt + password)
    stored = []
    for i in range(N):
        if i % gap == 0:
            stored.append(block)
        block = H(block)
    visited, extra = set(), 0
    for i in range(N):
        part = block[:8] if i % 2 == 0 else block[-8:]     # the two alternating rules
        j = int.from_bytes(part, "big") % N
        visited.add(j)
        item = stored[j // gap]
        for _ in range(j % gap):                           # rebuild a missing block
            item = H(item)
            extra += 1
        block = H(block + item)
    return block, len(visited), len(stored), extra


salt = secrets.token_bytes(16)
full, used, _, _ = run(b"secret123", salt)
print("blocks visited:", used, "of", N)
print("repeatable:", run(b"secret123", salt)[0] == full)
for gap in (1, 2, 4, 8):
    start = time.perf_counter()
    result, _, kept, extra = run(b"secret123", salt, gap)
    print(f"stored {kept:>5} blocks | same answer: {result == full} | "
          f"extra hashes: {extra:>6} | time: {time.perf_counter() - start:.2f}s")
