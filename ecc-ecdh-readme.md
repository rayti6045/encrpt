# Elliptic Curve Cryptography and ECDH — Algorithm Description

This document explains the **algorithms** that `ecc_ecdh.py` implements — not the Python code itself.

> **Educational implementation.** The example values below were calculated by hand. The curve is far too small to be secure; real programs should use a vetted library.

## 1. Overview

Elliptic Curve Cryptography (ECC) is **public-key** cryptography based on the points of an elliptic curve over a finite field. **ECDH** (Elliptic Curve Diffie–Hellman) lets two parties compute a shared secret over a public channel.

| Stage | What happens |
|---|---|
| 1 | **Curve check** — the curve must be non-singular |
| 2 | **Point check** — a point must satisfy the curve equation |
| 3 | **Point addition and doubling** — the group operation |
| 4 | **Scalar multiplication** — `kP` by double-and-add |
| 5 | **ECDH** — exchange public keys, compute the shared secret |

## 2. The curve

```
y² ≡ x³ + ax + b (mod p)
```

| Parameter | Value |
|---|---|
| Prime `p` | 17 |
| Coefficients `a`, `b` | 2, 2 |
| Base point `G` | (5, 1) |
| Order `n` of `G` | 19 |
| Cofactor | 1 |

The curve is **non-singular** if `4a³ + 27b² ≢ 0 (mod p)`. Here `140 mod 17 = 4`, so the condition holds.

The group consists of all solutions `(x, y)` plus the **point at infinity** `O`. This curve has 18 finite points and `O`, 19 in total. Since 19 is prime, every point except `O` generates the whole group.

## 3. Point check

A point is on the curve if both sides of the equation are equal modulo `p`.

| Point | Left side | Right side | On curve |
|---|---|---|---|
| (5, 1) | 1 | 1 | yes |
| (0, 0) | 0 | 2 | no |
| (6, 3) | 9 | 9 | yes |
| (3, 7) | 15 | 1 | no |

## 4. Group operation

- **Neutral element:** `P + O = P`.
- **Inverse:** `−P = (x, −y mod p)`, and `P + (−P) = O`.
- **Addition** (`x₁ ≠ x₂`): `λ = (y₂ − y₁)·(x₂ − x₁)⁻¹ mod p`
- **Doubling** (`P = Q`, `y₁ ≠ 0`): `λ = (3x₁² + a)·(2y₁)⁻¹ mod p`

In both cases:

```
x₃ = λ² − x₁ − x₂   mod p
y₃ = λ(x₁ − x₃) − y₁   mod p
```

Division means multiplication by the **modular inverse**. For example, `3⁻¹ mod 17 = 6`, because `3·6 = 18 ≡ 1`.

Examples:

```
(5,1) + (6,3) = (10,6)
2·(5,1)       = (6,3)
```

## 5. Scalar multiplication

`kP` is `P` added to itself `k` times. **Double-and-add** reads the bits of `k` from the lowest one:

1. Start with `result = O`.
2. If the current bit is 1, add `P` to the result.
3. Double `P` and move to the next bit.

This needs about `log₂ k` doublings and at most as many additions.

Because the order of `G` is 19, `19G = O` and `kG = (k mod 19)·G`.

## 6. ECDH key exchange

| Step | Alice | Bob |
|---|---|---|
| Private key | `dA = 5` | `dB = 7` |
| Public key | `QA = dA·G = (9,16)` | `QB = dB·G = (0,6)` |
| Exchange | receives `QB` | receives `QA` |
| Shared secret | `dA·QB = (10,11)` | `dB·QA = (10,11)` |

Both obtain the same point, because `dA·(dB·G) = dB·(dA·G)`. Here `5·7 = 35 ≡ 16 (mod 19)`, so the secret is `16G = (10,11)`.

> **Correction to the course handout:** it gives the shared secret as `(9, 1)`. The correct value is `(10, 11)`; `(9, 1)` equals `2·QB`.

## 7. Security notes

- **Discrete logarithm problem.** Security rests on the difficulty of finding `d` from `G` and `Q = dG`. With only 19 points, `d` can be found by trying all values.
- **Real curves.** Use standard ones such as P-256 or Curve25519, with a group order of about 2²⁵² or more.
- **Public key validation.** Check that a received point is not `O`, is on the curve and belongs to the correct subgroup. The program has a curve check function but does not apply it to exchanged keys.
- **Authentication.** Plain ECDH is open to man-in-the-middle attacks.
- **Key derivation.** The shared point should not be used directly as a key; apply a key derivation function.
- **Side channels.** Double-and-add here is not constant-time.
- **Quantum computers.** Shor's algorithm would break ECDH on a large enough quantum computer.

## 8. Reference list

1. Certicom Research, *SEC 1: Elliptic Curve Cryptography*, Version 2.0, 2009. <https://www.secg.org/sec1-v2.pdf>
2. D. McGrew, K. Igoe, M. Salter, *RFC 6090: Fundamental Elliptic Curve Cryptography Algorithms*, 2011. <https://datatracker.ietf.org/doc/html/rfc6090>
3. NIST, *SP 800-56A Rev. 3: Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*, 2018. <https://doi.org/10.6028/NIST.SP.800-56Ar3>
4. NIST, *SP 800-186: Recommendations for Discrete Logarithm-Based Cryptography: Elliptic Curve Domain Parameters*, 2023. <https://doi.org/10.6028/NIST.SP.800-186>
5. C. Paar, J. Pelzl, *Understanding Cryptography*, Springer, 2010, Chapter 9.
6. Wikipedia: [Elliptic-curve cryptography](https://en.wikipedia.org/wiki/Elliptic-curve_cryptography), [Elliptic-curve Diffie–Hellman](https://en.wikipedia.org/wiki/Elliptic-curve_Diffie%E2%80%93Hellman)
