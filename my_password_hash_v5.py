"""Two passes, overwrite, and a secret key that steers pass 2. NOT for real passwords."""
import hashlib
import hmac
import secrets
import sys
import time

N = 2 ** 16
LIMIT = 20_000_000
sys.setrecursionlimit(100_000)


def H(data):
    return hashlib.sha256(data).digest()


def fingerprint(key):
    return H(b"fingerprint" + key)


def run(password, salt, key, key_print, keep1=None, keep2=None):
    """keep1/keep2 = block numbers stored from each pass. None means store everything."""
    if not hmac.compare_digest(fingerprint(key), key_print):
        raise PermissionError("wrong key")
    keep1 = set(range(N)) if keep1 is None else keep1
    keep2 = set(range(N)) if keep2 is None else keep2
    one = {0: H(len(salt).to_bytes(4, "big") + salt + password)}
    two, hashes = {}, 0

    def count():
        nonlocal hashes
        hashes += 1
        if hashes > LIMIT:
            raise TimeoutError

    def make1(previous, i):
        count()
        j = int.from_bytes(previous, "big") % i
        return H(previous + (previous if j == i - 1 else first(j)))

    def first(i):
        return one[i] if i in one else make1(first(i - 1), i)

    def make2(previous, i):
        count()
        j = int.from_bytes(hmac.new(key, previous, hashlib.sha256).digest(), "big") % N
        other = second(j) if j < i else first(j)     # new value if already overwritten
        return H(first(i) + previous + other)

    def second(i):
        if i in two:
            return two[i]
        return make2(second(i - 1) if i else first(N - 1), i)

    block = one[0]
    for i in range(1, N):
        block = make1(block, i)
        if i in keep1:
            one[i] = block
    for i in range(N):                                # block before 0 is the last one
        block = make2(block, i)
        if i in keep2:
            two[i] = block
            if len(keep1) == N:
                del one[i]                            # overwrite the old value
    return block, hashes


key, salt = secrets.token_bytes(32), secrets.token_bytes(16)
stored_print = fingerprint(key)
answer, normal = run(b"secret123", salt, key, stored_print)
print("repeatable:", run(b"secret123", salt, key, stored_print)[0] == answer)
print("other password gives same answer:", run(b"secret124", salt, key, stored_print)[0] == answer)
try:
    run(b"secret123", salt, secrets.token_bytes(32), stored_print)
    print("wrong key: accepted")
except PermissionError:
    print("wrong key: rejected")

def early_and_spaced(total, gap):
    """Every gap-th block, topped up with the earliest blocks until `total` are chosen."""
    keep = set(range(0, N, gap))
    for i in range(N):
        if len(keep) >= total:
            break
        keep.add(i)
    return keep


for label, total in [("three quarters", 3 * N // 4), ("half", N // 2), ("quarter", N // 4)]:
    each = total // 2                                 # split between old and new values
    gap = max(2, 2 * N // each)
    plans = {"early + spaced": early_and_spaced(each, gap),
             "evenly spaced": set(i * N // each for i in range(each))}
    for plan, keep1 in plans.items():
        keep2 = set(i * N // each for i in range(each))
        start = time.perf_counter()
        try:
            result, hashes = run(b"secret123", salt, key, stored_print, keep1, keep2)
            outcome = f"same answer {result == answer}, {hashes / normal:.1f}x work"
        except (TimeoutError, RecursionError) as error:
            outcome = f"attack not finished ({type(error).__name__})"
        print(f"{label} ({len(keep1) + len(keep2)} blocks), {plan}: {outcome}, "
              f"{time.perf_counter() - start:.2f}s")
