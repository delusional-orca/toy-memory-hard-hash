# Toy memory-hard password hash

> **Warning: experimental toy. Do not use it for real passwords.** Use Argon2id from a maintained library.

A learning project that explores how a password hash can be made costly to compute with less memory. It was built with help from an AI assistant (Claude), which wrote the code and test attacks as the ideas were developed.

## Design (version 5)

Settings: N = 65,536 blocks, H = SHA-256, `||` means joining bytes. Integers are read as big-endian.

1. Check that H("fingerprint" || key) matches the stored fingerprint.
2. Set block[0] = H(salt length as 4 bytes || salt || password).
3. Pass 1, for i = 1 to N-1: j = block[i-1] mod i, then block[i] = H(block[i-1] || block[j]).
4. Pass 2, for i = 0 to N-1:
   - previous = block[i-1] (for i = 0, block[N-1])
   - j = HMAC-SHA256(key, previous) mod N
   - overwrite block[i] with H(block[i] || previous || block[j]), using whatever block[j] holds at that moment
5. The output is the final block[N-1].

## Run it

    python3 my_password_hash_v5.py

Only the Python standard library is needed. The script makes a random key and salt and uses a sample password. It does not prompt for input.

## Test results

The attacker is assumed to know the method, salt and key, and tries to get the same output while storing fewer blocks. Figures are from two runs and will vary.

| Memory kept in version 5 | Result |
|---|---|
| Three quarters | Same output, about 10-12 times the work (two runs) |
| Half | Not finished within 20,000,000 hashes |
| Quarter | Not finished within 20,000,000 hashes |

An unfinished attack is **not** evidence of security. The attacks tried here are simple.

## History (in `history/`)

| File | Finding |
|---|---|
| `my_password_hash.py` | Positions mod 7 and mod 11 needed only 11 blocks |
| `my_password_hash_v2.py` | One eighth of the memory took about twice the time |
| `my_password_hash_v3.py` | Blocks of the form g^i mod p needed no memory list |
| `my_password_hash_v4.py` | Half memory cost about 2 times the work |
| `attack_v4.py` | Better block choice attacked version 4 with a quarter of the memory (46 times the work) |

## Known limits

- No security proof and no expert review.
- Positions depend on secret values, so memory access timing may leak information.
- The key fingerprint is fast to compute, so the key must be long and random.
- 2 MiB of block data is small, and Python is slow compared with attacker hardware.
- The ideas (pepper, multiple passes, data-dependent positions) are already known.

## Open question
How would you compute version 5 using half the memory or less, at a practical cost?
