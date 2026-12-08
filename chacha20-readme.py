# ChaCha20 Stream Cipher — Algorithm Description

This document explains the **algorithm** that `chacha20.py` implements — not the Python code itself. Every section lists its sources; the same sources are referenced in the code comments.

> **Educational implementation.** It was checked against the RFC 8439 test vectors (Sections 2.1.1, 2.3.2, 2.4.2) and against the Python `cryptography` library, but real programs should use a vetted library.

## 1. Overview

ChaCha20 (D. J. Bernstein, 2008) is a **symmetric stream cipher**. From a secret key and a nonce it generates a pseudo-random **keystream**, which is XORed with the data.

| Stage | What happens |
|---|---|
| 1 | **State setup** — constants, key, block counter and nonce form a 4×4 matrix of 32-bit words |
| 2 | **Rounds** — 20 rounds of quarter-round operations mix the matrix |
| 3 | **Feed-forward** — the initial matrix is added to the result |
| 4 | **Serialization** — the 16 words become 64 bytes of keystream |
| 5 | **XOR** — data ⊕ keystream; the counter increases for the next block |

```
key, nonce, counter ─► [ block function ] ─► keystream
                                                 │
plaintext ──────────────────────────────────────►⊕─► ciphertext
```

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8439> — RFC 8439: ChaCha20 and Poly1305 for IETF Protocols
- <https://cr.yp.to/chacha.html> — the ChaCha family

## 2. Stream ciphers in general

A **block cipher** transforms fixed-size blocks of data. A **stream cipher** produces a keystream and combines it with data of any length:

```
C = P ⊕ KS          P = C ⊕ KS
```

- Encryption and decryption are the **same operation**.
- No padding is needed: the ciphertext is as long as the plaintext.
- The keystream must **never be reused**.

Source:
- <https://en.wikipedia.org/wiki/Stream_cipher> — stream ciphers

## 3. Operations

ChaCha20 uses only three operations on 32-bit words (an **ARX** design):

| Operation | Meaning |
|---|---|
| `a + b` | addition modulo 2³² |
| `a ⊕ b` | bitwise XOR |
| `a <<< n` | cyclic left rotation by `n` bits |

Addition makes the cipher non-linear; rotation and XOR spread changes between bit positions. There are no lookup tables, which helps to avoid cache-timing attacks.

## 4. The state

```
 0: const    1: const    2: const    3: const
 4: key      5: key      6: key      7: key
 8: key      9: key     10: key     11: key
12: counter 13: nonce   14: nonce   15: nonce
```

- **Constants:** the text `expand 32-byte k` = `61707865 3320646e 79622d32 6b206574`.
- **Key:** 256 bits (8 words).
- **Counter:** 32 bits, the block number; this program starts at 1.
- **Nonce:** 96 bits (3 words), unique for each message under one key.

All words are read **little-endian**.

Source:
- <https://datatracker.ietf.org/doc/html/rfc8439> — RFC 8439, Section 2.3

## 5. Quarter round

The basic step changes four words `a, b, c, d`:

```
a += b;  d ^= a;  d <<<= 16
c += d;  b ^= c;  b <<<= 12
a += b;  d ^= a;  d <<<= 8
c += d;  b ^= c;  b <<<= 7
```

Test vector:

```
input:  a = 11111111  b = 01020304  c = 9b8d6f43  d = 01234567
output: a = ea2a92f4  b = cb1cf8ce  c = 4581472e  d = 5881c4bb
```

Source:
- <https://datatracker.ietf.org/doc/html/rfc8439> — RFC 8439, Sections 2.1 and 2.1.1

## 6. Block function

One **double round** applies the quarter round 8 times:

```
column round:    (0,4,8,12)  (1,5,9,13)  (2,6,10,14) (3,7,11,15)
diagonal round:  (0,5,10,15) (1,6,11,12) (2,7,8,13)  (3,4,9,14)
```

It is repeated 10 times (20 rounds). Then each word of the **initial** state is added to the corresponding word of the result (mod 2³²). Without this step the rounds could be run backwards to recover the key. The 16 words are written little-endian, giving 64 bytes.

Source:
- <https://datatracker.ietf.org/doc/html/rfc8439> — RFC 8439, Section 2.3

## 7. Encryption and decryption

1. Choose a random 96-bit nonce.
2. For block `i` compute `KS_i = block(key, 1 + i, nonce)`.
3. `C_i = P_i ⊕ KS_i`; unused bytes of the last keystream block are discarded.
4. Output `nonce || C`.

Decryption reads the nonce from the first 12 bytes, generates the same keystream and XORs it with the ciphertext.

Source:
- <https://datatracker.ietf.org/doc/html/rfc8439> — RFC 8439, Section 2.4

## 8. Parameters

| Parameter | This program |
|---|---|
| Key | 256 bits |
| Nonce | 96 bits, random |
| Block counter | 32 bits, starts at 1 |
| Keystream block | 512 bits (64 bytes) |
| Rounds | 20 |
| Ciphertext length | message length + 12 bytes of nonce |
| Key file | `chacha20_key.txt`, 64 hex characters |

## 9. Security notes

- **Nonce reuse.** With the same key and nonce, `C1 ⊕ C2 = P1 ⊕ P2`, which reveals information about both messages.
- **Random nonces.** Repetition is unlikely for a moderate number of messages; for very large numbers use a counter-based nonce or change the key.
- **No integrity.** Flipping a ciphertext bit flips the same plaintext bit, and a wrong key gives garbage rather than an error. Real systems use **ChaCha20-Poly1305** (RFC 8439, Section 2.8).
- **Message limit.** The 32-bit counter limits one message to about 256 GB.
- **Side channels.** This Python program is not guaranteed to be constant-time.

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8439> — RFC 8439, Section 4
- <https://en.wikipedia.org/wiki/Stream_cipher_attacks> — keystream reuse and bit-flipping

## 10. Reference list

1. Y. Nir, A. Langley, *RFC 8439: ChaCha20 and Poly1305 for IETF Protocols*, 2018. <https://datatracker.ietf.org/doc/html/rfc8439>
2. D. J. Bernstein, *ChaCha, a variant of Salsa20*, 2008. <https://cr.yp.to/chacha/chacha-20080128.pdf>
3. Wikipedia: [ChaCha20](https://en.wikipedia.org/wiki/Salsa20#ChaCha_variant), [Stream cipher](https://en.wikipedia.org/wiki/Stream_cipher)
