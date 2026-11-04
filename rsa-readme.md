# RSA Public-Key Cryptosystem — Algorithm Description

This document explains the **algorithm** that `rsa.py` implements — not the Python code itself. Every section lists its sources; the same sources are referenced in the code comments.

> **Educational implementation.** Encryption and decryption were checked against the Python `cryptography` library in both directions (our ciphertext decrypted by the library and vice versa), including the maximum message length, but real programs should use a vetted library.

## 1. Overview

RSA (Rivest, Shamir, Adleman, 1977) is a **public-key** (asymmetric) cryptosystem: every user has a **key pair** — a **public key** that anyone may know and a **private key** that only the owner keeps. Whatever is encrypted with the public key can only be decrypted with the private key. Its security rests on the difficulty of **factoring** a large number `n = p·q` into its two prime factors.

| Stage | What happens |
|---|---|
| 1 | **Prime generation** — two random large primes `p` and `q` are found (Miller–Rabin test) |
| 2 | **Key generation** — `n = p·q`, public exponent `e`, private exponent `d = e⁻¹ mod λ(n)` |
| 3 | **Padding** — the message is placed in a block of `k` bytes together with random bytes (PKCS #1 v1.5) |
| 4 | **Encryption** — the block is read as a number `m` and raised to the power `e`: `c = mᵉ mod n` |
| 5 | **Decryption** — `m = cᵈ mod n` (computed faster with the Chinese Remainder Theorem), then the padding is removed |

```
                 public key (n, e)                         private key (n, d)
                        │                                         │
message ─► padding ─► m ─► [ c = mᵉ mod n ] ─► ciphertext c ─► [ m = cᵈ mod n ] ─► remove padding ─► message
```

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, PKCS #1 v2.2: RSA Cryptography Specifications
- <https://en.wikipedia.org/wiki/RSA_(cryptosystem)> — overview of RSA

## 2. Public-key cryptography in general

In a **symmetric** cipher (ECB/CBC, SPN, Feistel) both sides use the same secret key, so they must agree on it beforehand over a secure channel. In **public-key** cryptography the encryption key can be published:

- **Anyone** can encrypt for Alice using her public key.
- **Only Alice** can decrypt, because only she has the private key.
- Deriving the private key from the public key must be infeasible — for RSA this is as hard as factoring `n` (as far as is known).

The same key pair also gives **digital signatures** (the private key is used to sign, the public key to verify) — see `README_RSA_SIGNATURE.md`.

| | Block cipher (ECB/CBC/SPN/Feistel) | Hash function (SHA-256) | RSA |
|---|---|---|---|
| Key | one secret key | no | key pair: public + private |
| Reversible | yes, with the key | no (one-way) | yes, with the private key |
| Based on | substitutions, permutations, XOR | bit operations | number theory (modular powers) |
| Speed | fast | very fast | slow (big-number arithmetic) |
| Goal | confidentiality | integrity / fingerprint | key exchange, short messages, signatures |

Because RSA is slow and can only encrypt messages shorter than `n`, in practice it encrypts a random **symmetric key**, and the data itself is encrypted with a block cipher (**hybrid encryption**).

Sources:
- <https://en.wikipedia.org/wiki/Public-key_cryptography> — public-key cryptography
- <https://en.wikipedia.org/wiki/Hybrid_cryptosystem> — hybrid encryption
- W. Diffie, M. Hellman, "New Directions in Cryptography", *IEEE Trans. Information Theory*, 1976 — the idea of public-key cryptography

## 3. Mathematical background

All computations are done **modulo `n`**: `a mod n` is the remainder after division by `n`.

| Notion | Meaning |
|---|---|
| `gcd(a, b)` | greatest common divisor |
| `lcm(a, b)` | least common multiple, `a·b / gcd(a, b)` |
| `a⁻¹ mod m` | modular inverse: the number `x` with `a·x ≡ 1 (mod m)`; exists only if `gcd(a, m) = 1` |
| `λ(n)` | Carmichael function; for `n = p·q`: `λ(n) = lcm(p−1, q−1)` |
| `φ(n)` | Euler's totient; for `n = p·q`: `φ(n) = (p−1)(q−1)` |

**Why RSA works.** For every `m`, `m^λ(n) ≡ 1 (mod n)` when `gcd(m, n) = 1` (Carmichael's theorem; the result also holds for the other `m` because `n` is square-free). Since `e·d ≡ 1 (mod λ(n))`, we can write `e·d = 1 + k·λ(n)`, and therefore

```
(mᵉ)ᵈ = m^(1 + k·λ(n)) = m · (m^λ(n))ᵏ ≡ m · 1ᵏ = m   (mod n)
```

so decryption undoes encryption. The original paper used `φ(n)` instead of `λ(n)`; both work, `λ(n)` gives a smaller `d` and is used by modern standards.

**Modular inverse.** `d = e⁻¹ mod λ(n)` is found with the **extended Euclidean algorithm**, which returns `x, y` with `e·x + λ(n)·y = gcd(e, λ(n)) = 1`; then `d = x mod λ(n)`.

**Modular exponentiation.** `mᵉ mod n` is computed by *square-and-multiply* (Python's built-in `pow(m, e, n)`), which needs only about `2·log₂(e)` multiplications, and never creates a number larger than `n²`.

Sources:
- <https://en.wikipedia.org/wiki/Carmichael_function> — Carmichael function λ(n)
- <https://en.wikipedia.org/wiki/Extended_Euclidean_algorithm> — extended Euclidean algorithm and modular inverses
- <https://en.wikipedia.org/wiki/Modular_exponentiation> — square-and-multiply

## 4. Key generation

### Step 1: random primes

Each prime `p`, `q` has `KEY_BITS / 2 = 1024` bits:

1. Take a random 1024-bit number; set its **two top bits** (so `p·q` has exactly 2048 bits) and its **lowest bit** (so it is odd).
2. Reject it if `p mod e = 1` — then `gcd(e, p−1) ≠ 1` and `d` would not exist.
3. Quick **trial division** by small primes (< 2000) rejects most candidates cheaply.
4. Run the **Miller–Rabin test** with 40 random bases.

By the prime number theorem, about one in `ln(2¹⁰²⁴) ≈ 710` numbers of this size is prime (one in ~355 odd ones), so a few hundred candidates are tried on average.

### Step 2: Miller–Rabin test

Write `n − 1 = 2ˢ · d` with `d` odd. For a random base `a` in `[2, n−2]` compute `x = aᵈ mod n`, then square it up to `s−1` times. If `n` is prime, the sequence must start with `1` or reach `n−1` (because the only square roots of 1 modulo a prime are ±1). If it does not, `a` is a **witness** and `n` is certainly composite. A composite number fools one random base with probability at most **1/4**, so 40 rounds give an error probability below `2⁻⁸⁰`.

### Step 3: the keys

```
n    = p · q                       modulus (2048 bits)
e    = 65537 = 2¹⁶ + 1             public exponent
λ(n) = lcm(p − 1, q − 1)
d    = e⁻¹ mod λ(n)                private exponent

public key  = (n, e)
private key = (n, d)  plus  p, q, dP = d mod (p−1), dQ = d mod (q−1), qInv = q⁻¹ mod p
```

Two additional checks follow NIST FIPS 186-5: `|p − q|` must be larger than `2^(1024−100)` (if `p` and `q` are close, **Fermat factorisation** finds them quickly), and `d` must be larger than `2^1024` (small `d` is broken by Wiener's attack).

`e = 65537` is prime and has only two `1` bits, so encryption needs just 17 multiplications; it is used by almost all real RSA keys.

The program stores each key as a text file with one `name = hexadecimal value` line per number (`public_key.txt`, `private_key.txt`).

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 3.1 (RSA public key) and Section 3.2 (RSA private key, CRT form)
- <https://doi.org/10.6028/NIST.FIPS.186-5> — NIST FIPS 186-5, Digital Signature Standard: requirements for RSA key pairs (size of `e`, `|p − q|`, `d`)
- <https://en.wikipedia.org/wiki/Miller%E2%80%93Rabin_primality_test> — Miller–Rabin test and its error bound
- <https://en.wikipedia.org/wiki/Prime_number_theorem> — density of primes
- <https://en.wikipedia.org/wiki/Fermat%27s_factorization_method> — why `p` and `q` must not be close
- <https://en.wikipedia.org/wiki/Wiener%27s_attack> — why `d` must not be small

## 5. Bytes and numbers

RSA works on **integers**, but messages are **bytes**. PKCS #1 defines two conversions, both **big-endian** (most significant byte first), where `k` is the length of `n` in bytes (256 for a 2048-bit key):

```
OS2IP(bytes)     = integer whose base-256 digits are the bytes      (Octet String to Integer Primitive)
I2OSP(x, k)      = x written as exactly k bytes, with leading zeros  (Integer to Octet String Primitive)
```

The ciphertext is always exactly `k` bytes long, even when the number `c` happens to be small.

Source:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 4.1 (I2OSP) and Section 4.2 (OS2IP)

## 6. Encryption and decryption primitives

The RSA operations themselves are:

```
RSAEP (encryption):  c = mᵉ mod n        requires 0 ≤ m < n
RSADP (decryption):  m = cᵈ mod n        requires 0 ≤ c < n
```

### Faster decryption with the Chinese Remainder Theorem (CRT)

Instead of one exponentiation modulo the 2048-bit `n`, two exponentiations modulo the 1024-bit primes are done and the results are combined:

```
m1 = c^dP mod p
m2 = c^dQ mod q
h  = qInv · (m1 − m2) mod p
m  = m2 + h · q
```

Exponentiation cost grows roughly with the cube of the number size, so two half-size operations are about **4 times faster**. The result is the same number `m`, because by the CRT a number below `n = p·q` is uniquely determined by its remainders modulo `p` and modulo `q`.

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 5.1.1 (RSAEP) and Section 5.1.2 (RSADP, with the CRT method)
- <https://en.wikipedia.org/wiki/RSA_(cryptosystem)#Using_the_Chinese_remainder_algorithm> — CRT decryption
- <https://en.wikipedia.org/wiki/Chinese_remainder_theorem> — Chinese Remainder Theorem

## 7. Toy example

With tiny numbers (insecure, just to see the arithmetic):

```
p = 61, q = 53
n = 61 · 53 = 3233
λ(n) = lcm(60, 52) = 780
e = 17                      (gcd(17, 780) = 1)
d = 17⁻¹ mod 780 = 413      (17 · 413 = 7021 = 9 · 780 + 1)

encrypt m = 65:   c = 65¹⁷  mod 3233 = 2790
decrypt c = 2790: m = 2790⁴¹³ mod 3233 = 65
```

(With `φ(n) = 3120` instead of `λ(n)`, the classic textbook value `d = 2753` is obtained; it decrypts equally well.)

Source:
- <https://en.wikipedia.org/wiki/RSA_(cryptosystem)#Example> — the same example

## 8. Padding (RSAES-PKCS1-v1_5)

**Textbook RSA** (`c = mᵉ mod n` applied directly to the message) is insecure:

- it is **deterministic** — the same message always gives the same ciphertext, so an attacker can guess-and-check short messages ("yes"/"no");
- small messages with `mᵉ < n` can be recovered by taking an ordinary `e`-th root;
- it is **malleable**: `c · 2ᵉ` decrypts to `2m`.

Padding fixes this by placing the message inside a block of exactly `k` bytes that contains fresh random bytes. PKCS #1 v1.5 builds the **encoded message**:

```
EM = 00 | 02 | PS (random non-zero bytes, at least 8) | 00 | M
      1    1          k − mLen − 3 bytes                1   mLen
```

- The leading `00` makes the number `EM` smaller than `n`.
- `02` marks an **encryption** block (`01` is used for signatures).
- `PS` is random and **non-zero**, so the first `00` after it unambiguously marks the start of the message.
- The message can be at most `k − 11` bytes: **245 bytes** for a 2048-bit key.

**Decryption** computes `EM`, then checks that it starts with `00 02`, that a `00` separator exists and that at least 8 padding bytes precede it; otherwise it reports a single, uninformative "decryption error" (different error messages could help an attacker — see Section 10).

Example for the message `hi` with a 2048-bit key (`k = 256`):

```
00 02 | 3f a1 07 … 9c  (251 random non-zero bytes) | 00 | 68 69
```

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 7.2.1 (encryption) and Section 7.2.2 (decryption) of RSAES-PKCS1-v1_5
- <https://en.wikipedia.org/wiki/RSA_(cryptosystem)#Padding> — why padding is needed

## 9. Parameters

| Parameter | This program |
|---|---|
| Modulus `n` | 2048 bits (`k` = 256 bytes) |
| Primes `p`, `q` | 1024 bits each |
| Public exponent `e` | 65537 |
| Primality test | trial division + 40 rounds of Miller–Rabin |
| Padding | PKCS #1 v1.5 (encryption block type 02) |
| Maximum message length | `k − 11` = 245 bytes |
| Ciphertext length | `k` = 256 bytes (512 hex characters) |
| Security level | about 112 bits (NIST SP 800-57) |

## 10. Security notes

- **Key size.** 2048 bits gives about 112-bit security and is the current minimum; 3072 bits (~128-bit security) is recommended for keys that must stay secure for a long time. RSA-512 and RSA-768 moduli have been factored publicly.
- **Padding oracle.** PKCS #1 v1.5 encryption is vulnerable to **Bleichenbacher's attack** (1998) if an attacker can learn whether a ciphertext had valid padding — even through timing differences. New systems should use **RSAES-OAEP** (RFC 8017, Section 7.1). This program is not constant-time.
- **Randomness.** Primes and padding must come from a cryptographically secure random generator (`secrets`, not `random`); weak randomness has led to real keys sharing a prime factor.
- **Quantum computers.** Shor's algorithm would factor `n` efficiently on a large quantum computer; post-quantum algorithms (e.g. ML-KEM, FIPS 203) are being standardised as replacements.
- **One key, one purpose.** Use separate key pairs for encryption and for signatures (the signature program uses its own key files).

Sources:
- <https://doi.org/10.6028/NIST.SP.800-57pt1r5> — NIST SP 800-57 Part 1 Rev. 5: key sizes and security strength
- D. Bleichenbacher, "Chosen Ciphertext Attacks Against Protocols Based on the RSA Encryption Standard PKCS #1", *CRYPTO 1998*
- <https://en.wikipedia.org/wiki/RSA_numbers> — factored RSA challenge numbers
- <https://en.wikipedia.org/wiki/Shor%27s_algorithm> — Shor's algorithm

## 11. Reference list

1. K. Moriarty, B. Kaliski, J. Jonsson, A. Rusch, *RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2*, 2016. <https://datatracker.ietf.org/doc/html/rfc8017>
2. R. L. Rivest, A. Shamir, L. Adleman, "A Method for Obtaining Digital Signatures and Public-Key Cryptosystems", *Communications of the ACM* 21(2), 1978.
3. W. Diffie, M. E. Hellman, "New Directions in Cryptography", *IEEE Transactions on Information Theory* 22(6), 1976.
4. NIST, *FIPS PUB 186-5: Digital Signature Standard (DSS)*, 2023. <https://doi.org/10.6028/NIST.FIPS.186-5>
5. NIST, *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management*, 2020. <https://doi.org/10.6028/NIST.SP.800-57pt1r5>
6. G. L. Miller, "Riemann's Hypothesis and Tests for Primality", *J. Computer and System Sciences*, 1976; M. O. Rabin, "Probabilistic Algorithm for Testing Primality", *J. Number Theory*, 1980.
7. D. Bleichenbacher, "Chosen Ciphertext Attacks Against Protocols Based on the RSA Encryption Standard PKCS #1", *CRYPTO 1998*.
8. Wikipedia: [RSA (cryptosystem)](https://en.wikipedia.org/wiki/RSA_(cryptosystem)), [Public-key cryptography](https://en.wikipedia.org/wiki/Public-key_cryptography), [Miller–Rabin primality test](https://en.wikipedia.org/wiki/Miller%E2%80%93Rabin_primality_test), [Extended Euclidean algorithm](https://en.wikipedia.org/wiki/Extended_Euclidean_algorithm), [Carmichael function](https://en.wikipedia.org/wiki/Carmichael_function), [Chinese remainder theorem](https://en.wikipedia.org/wiki/Chinese_remainder_theorem), [Modular exponentiation](https://en.wikipedia.org/wiki/Modular_exponentiation)
