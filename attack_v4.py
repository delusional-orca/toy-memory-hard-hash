"""Attack the v4 hash with about a quarter of the memory, using smarter choices of blocks."""
import hashlib
import secrets
import time

N = 2 ** 16
QUARTER = N // 4
LIMIT = 20_000_000


def H(data):
    return hashlib.sha256(data).digest()


def run(first, keep):
    """keep = set of block numbers the attacker stores."""
    stored, hashes = {0: first}, 0

    def make(previous, i):
        nonlocal hashes
        hashes += 1
        if hashes > LIMIT:
            raise TimeoutError
        j = int.from_bytes(previous, "big") % i
        return H(previous + (previous if j == i - 1 else get(j)))

    def get(i):
        return stored[i] if i in stored else make(get(i - 1), i)

    block = first
    for i in range(1, N):
        block = make(block, i)
        if i in keep:
            stored[i] = block
    return block, len(stored), hashes


def usage(first):
    """How often each block is used. Needs one full-memory run, so it is a best-case peek."""
    blocks, count = [first], [0] * N
    for i in range(1, N):
        j = int.from_bytes(blocks[-1], "big") % i
        count[j] += 1
        blocks.append(H(blocks[-1] + blocks[j]))
    return blocks[-1], count


def top_up(base, order):
    keep = set(base)
    for i in order:
        if len(keep) >= QUARTER:
            break
        keep.add(i)
    return keep


first = H(secrets.token_bytes(16) + b"secret123")
answer, count = usage(first)
spaced = range(0, N, 8)                       # every 8th block, so gaps stay short
plans = {
    "every 4th block": set(range(0, N, 4)),
    "every 8th + earliest blocks": top_up(spaced, range(N)),
    "every 8th + most used (peeked)": top_up(spaced, sorted(range(N), key=lambda i: -count[i])),
}
for name, keep in plans.items():
    start = time.perf_counter()
    try:
        result, kept, hashes = run(first, keep)
        print(f"{name}: stored {kept}, same answer {result == answer}, hashes {hashes} "
              f"({hashes / (N - 1):.1f}x), {time.perf_counter() - start:.2f}s")
    except TimeoutError:
        print(f"{name}: gave up after {LIMIT} hashes, {time.perf_counter() - start:.2f}s")
