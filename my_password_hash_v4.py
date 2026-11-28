"""block[i] = H(block[i-1] + block[j]), j = block[i-1] mod i. NOT for real passwords."""
import hashlib
import secrets
import time

N = 2 ** 16
LIMIT = 20_000_000        # the attack gives up after this many hashes


def run(password, salt, gap=1):
    """gap=1 stores every block. Larger gaps store fewer and rebuild the rest."""
    first = hashlib.sha256(len(salt).to_bytes(4, "big") + salt + password).digest()
    stored = {0: first}
    hashes = 0

    def make(previous, i):
        nonlocal hashes
        hashes += 1
        if hashes > LIMIT:
            raise TimeoutError
        j = int.from_bytes(previous, "big") % i
        older = previous if j == i - 1 else get(j)
        return hashlib.sha256(previous + older).digest()

    def get(i):
        if i in stored:
            return stored[i]
        return make(get(i - 1), i)

    block = first
    for i in range(1, N):
        block = make(block, i)
        if i % gap == 0:
            stored[i] = block
    return block, len(stored), hashes


salt = secrets.token_bytes(16)
full = run(b"secret123", salt)[0]
for gap in (1, 2, 4, 8):
    start = time.perf_counter()
    try:
        result, kept, hashes = run(b"secret123", salt, gap)
        print(f"stored {kept:>5} | same answer: {result == full} | hashes: {hashes:>9} "
              f"| time: {time.perf_counter() - start:.2f}s")
    except TimeoutError:
        print(f"stored 1 in {gap} | attack gave up after {LIMIT} hashes "
              f"| time: {time.perf_counter() - start:.2f}s")
