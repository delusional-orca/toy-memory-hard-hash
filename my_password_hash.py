"""Experimental password hash using alternating mod positions. NOT for real passwords."""
import hashlib
import secrets
import time

N = 2 ** 16          # blocks of 32 bytes (2 MiB of raw data)


def H(data):
    return hashlib.sha256(data).digest()


def run(password, salt, moduli, keep=N):
    """Hash while storing only the first `keep` blocks."""
    block = H(len(salt).to_bytes(4, "big") + salt + password)
    memory = []
    for _ in range(N):
        if len(memory) < keep:
            memory.append(block)
        block = H(block)
    visited = set()
    for i in range(N):
        j = int.from_bytes(block, "big") % moduli[i % len(moduli)]
        visited.add(j)
        block = H(block + memory[j])
    return block, len(visited)


def bits_changed(a, b):
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


salt = secrets.token_bytes(16)
for name, moduli in [("your rule (mod 7, mod 11)", (7, 11)), ("changed rule (mod N)", (N,))]:
    start = time.perf_counter()
    result, used = run(b"secret123", salt, moduli)
    seconds = time.perf_counter() - start
    print(name)
    print(f"  blocks used: {used} of {N} | time: {seconds:.2f}s")
    print("  repeatable:", run(b"secret123", salt, moduli)[0] == result)
    diffs = [bits_changed(result, run(f"secret{n}".encode(), salt, moduli)[0]) for n in range(20)]
    print(f"  average bits changed: {sum(diffs) / len(diffs):.1f} of 256")
    try:
        cheat = run(b"secret123", salt, moduli, keep=11)[0] == result
    except IndexError:
        cheat = False
    print("  same answer storing only 11 blocks:", cheat)
