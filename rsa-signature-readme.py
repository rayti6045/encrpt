# RSA Digital Signature — Algorithm Description

This document explains the **algorithm** that `rsa_signature.py` implements — not the Python code itself. Every section lists its sources; the same sources are referenced in the code comments. The program reuses `rsa.py` (key generation and the RSA operation, see `README_RSA.md`) and `sha256.py` (the hash function, see `README_SHA256.md`).

> **Educational implementation.** The signatures were checked against the Python `cryptography` library: for the same key and message both produce byte-for-byte identical signatures, each verifies the other's signatures, and changed messages or signatures are rejected. Real programs should use a vetted library.

## 1. Overview

A **digital signature** is the electronic counterpart of a handwritten signature and a seal. The signer uses their **private key** to compute a signature for a document; anyone can check it with the signer's **public key**. The scheme implemented here is **RSASSA-PKCS1-v1_5 with SHA-256** (often written `SHA256withRSA`), the signature scheme used in X.509 certificates, TLS, PDF signing and many national e-signature systems.

| Stage | What happens |
|---|---|
| 1 | **Key generation** — the signer creates an RSA key pair (as in `rsa.py`), keeps the private key and publishes the public key |
| 2 | **Hashing** — the document of any size is reduced to a 256-bit SHA-256 digest |
| 3 | **Encoding** — the digest and an identifier of the hash algorithm are placed in a `k`-byte block with fixed padding (EMSA-PKCS1-v1_5) |
| 4 | **Signing** — the block is raised to the private exponent: `s = EMᵈ mod n` |
| 5 | **Verification** — the verifier computes `sᵉ mod n` and compares it with the block built from the received document |

```
SIGNER                                              VERIFIER
document ─► SHA-256 ─► encode ─► EM                 document' ─► SHA-256 ─► encode ─► EM'
                                  │                                                      │
              private key (n,d) ─► s = EMᵈ mod n ──── signature s ───► sᵉ mod n ──► compare ─► VALID / INVALID
                                                                       ▲
                                                         public key (n,e)
```

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, PKCS #1 v2.2, Section 8.2: RSASSA-PKCS1-v1_5
- <https://en.wikipedia.org/wiki/Digital_signature> — overview of digital signatures

## 2. Digital signatures in general

A digital signature scheme consists of three algorithms — **key generation**, **signing** (with the private key) and **verification** (with the public key) — and provides:

- **Authenticity:** the document was signed by the owner of the private key.
- **Integrity:** the document was not changed after signing — changing even one bit makes the signature invalid.
- **Non-repudiation:** the signer cannot later deny signing, because nobody else has the private key. (A MAC such as HMAC cannot give this: both sides share the same key, so either could have produced it.)
- **Unforgeability:** without the private key it is infeasible to produce a valid signature for any new document, even after seeing many signed documents.

A signature does **not** hide the document — it is sent in the clear alongside the signature. If confidentiality is also needed, the document is encrypted separately.

| | Hash (SHA-256) | HMAC | Digital signature (RSA) |
|---|---|---|---|
| Key | no | one shared secret key | key pair: private signs, public verifies |
| Who can create it | anyone | anyone with the shared key | only the private-key owner |
| Who can check it | anyone | only holders of the shared key | anyone with the public key |
| Integrity | only if the digest is delivered safely | yes | yes |
| Authenticity | no | yes | yes |
| Non-repudiation | no | no | yes |

Sources:
- <https://en.wikipedia.org/wiki/Digital_signature> — properties of digital signatures
- <https://doi.org/10.6028/NIST.FIPS.186-5> — NIST FIPS 186-5, Digital Signature Standard: approved signature algorithms (including RSA)

## 3. Signing with RSA: the idea, and hash-then-sign

RSA signing is RSA "encryption" with the keys swapped: the **private** exponent `d` is applied to the message representative, and the **public** exponent `e` undoes it:

```
RSASP1 (signature primitive):     s = mᵈ mod n
RSAVP1 (verification primitive):  m = sᵉ mod n        because (mᵈ)ᵉ = m^(e·d) ≡ m (mod n)
```

Since only the owner knows `d`, only they can produce an `s` that turns back into `m` under the public key.

Signing the raw document is not possible or safe:

- the document can be much longer than `n` (a 2048-bit key handles only 256 bytes);
- **textbook RSA signatures are forgeable** — they are multiplicative: from the signatures of `m1` and `m2`, the product `s1·s2 mod n` is a valid signature of `m1·m2`; and anyone can pick a random `s` and claim it signs `m = sᵉ mod n`.

Therefore the scheme signs a **hash** of the document (**hash-then-sign**) placed into a fixed, highly structured encoding. A forger would need an `s` whose `e`-th power is exactly that structure for the digest of a meaningful document, which is infeasible. Because the hash is collision resistant, signing the digest is as good as signing the document itself.

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 5.2.1 (RSASP1) and Section 5.2.2 (RSAVP1)
- <https://en.wikipedia.org/wiki/RSA_(cryptosystem)#Signing_messages> — RSA signing
- R. L. Rivest, A. Shamir, L. Adleman, "A Method for Obtaining Digital Signatures and Public-Key Cryptosystems", *CACM*, 1978 — signatures were part of the original RSA paper

## 4. Message encoding (EMSA-PKCS1-v1_5)

For a modulus of `k` bytes (`k = 256` for 2048 bits) the encoded message is:

```
EM = 00 | 01 | FF FF … FF | 00 | DigestInfo header (19 bytes) | SHA-256 digest (32 bytes)
      1    1   k − 54 bytes   1                                   
                                   └──────────────── T = 51 bytes ────────────────┘
```

1. Compute `H = SHA-256(document)` — 32 bytes, by `sha256.py`.
2. Prepend the **DigestInfo** header — the DER encoding of an ASN.1 structure that names the hash algorithm, so a verifier knows which hash was used and an attacker cannot substitute a weaker one:

```
30 31                                  SEQUENCE, 49 bytes
   30 0d                               SEQUENCE (AlgorithmIdentifier), 13 bytes
      06 09 60 86 48 01 65 03 04 02 01 OID 2.16.840.1.101.3.4.2.1 = SHA-256
      05 00                            NULL (no parameters)
   04 20                               OCTET STRING, 32 bytes
      <32-byte SHA-256 digest>
```

3. Pad on the left with `00 01`, a run of `FF` bytes (at least 8) and a `00` separator to exactly `k` bytes.

The padding is **deterministic** (no randomness, unlike encryption padding), so the same key and document always give the same signature — which is why the program's output can be compared byte-for-byte with another library. The block type `01` distinguishes signature blocks from encryption blocks (`02`).

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 9.2: EMSA-PKCS1-v1_5, Note 1 (DigestInfo prefix for SHA-256)
- <https://en.wikipedia.org/wiki/X.690#DER_encoding> — DER encoding of ASN.1 structures

## 5. Signature generation

```
input:  private key (n, d, p, q, dP, dQ, qInv), document M
1. EM = EMSA-PKCS1-v1_5-ENCODE(M, k)
2. m  = OS2IP(EM)                          bytes → integer
3. s  = mᵈ mod n                           RSASP1, computed with the CRT as in rsa.py
4. S  = I2OSP(s, k)                        integer → exactly k bytes
output: signature S (256 bytes = 512 hex characters)
```

The program writes `S` in hexadecimal to `<document>.sig`, next to the signed file (a **detached signature**: the document itself is not changed).

Source:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 8.2.1: signature generation

## 6. Signature verification

```
input:  public key (n, e), document M, signature S
1. if length(S) ≠ k → INVALID
2. s   = OS2IP(S);  if s ≥ n → INVALID
3. m   = sᵉ mod n                          RSAVP1
4. EM  = I2OSP(m, k)
5. EM' = EMSA-PKCS1-v1_5-ENCODE(M, k)      built from the received document
6. VALID if EM = EM' (all k bytes), otherwise INVALID
```

Step 6 follows the method recommended by the standard: the verifier **builds the expected block and compares the whole thing**, instead of parsing `EM` and extracting a digest from it. Lenient parsers that skipped over the padding or ignored trailing bytes allowed **Bleichenbacher's 2006 forgery** for keys with `e = 3`, where a fake signature could be computed with an ordinary cube root.

If the document was changed, its SHA-256 digest changes completely (avalanche effect), so `EM'` differs from `EM`. If the signature was changed, `sᵉ mod n` becomes a random-looking number that does not have the required structure.

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 8.2.2: signature verification (and the note on comparing encodings)
- H. Finney, "Bleichenbacher's RSA signature forgery based on implementation error", IETF OpenPGP mailing list, August 2006 — description of the forgery

## 7. Electronic digital signature in practice (ЭЦП / ЭЦҚ)

A key pair alone proves only "this was signed by the owner of *this* public key". To make it legally meaningful, the public key must be **bound to a person**. That is done by a **public key infrastructure (PKI)**:

- A trusted **certification authority (CA)** checks the person's identity and issues a **certificate** (X.509): a document containing the person's name and identifier, their public key and validity dates, **signed by the CA's own key**.
- The **private key** stays with the owner — in a password-protected key file or a hardware token — and is never sent anywhere.
- To verify a signed document, the software checks the signature with the public key from the certificate, then checks the certificate itself: the CA's signature on it, its validity period and that it has not been **revoked** (CRL or OCSP).

In Kazakhstan this is the **ЭЦП (электронная цифровая подпись)**, regulated by the Law "On Electronic Document and Electronic Digital Signature" (2003). Certificates for citizens and organisations are issued by the National Certification Authority of the Republic of Kazakhstan (НУЦ РК), which links the public key to the person's IIN/BIN; documents are then signed with the private key, for example for eGov services. The cryptographic core is the same as in this program — hash the document, apply the private key — although national systems also support the GOST signature algorithms and wrap the signature in standard containers (CMS / XML signatures) together with the signer's certificate.

| This program | Real ЭЦП |
|---|---|
| `sign_private_key.txt` (plain text) | password-protected key container or token |
| `sign_public_key.txt` | X.509 certificate signed by the CA |
| `<file>.sig` (raw signature in hex) | CMS / XML signature including the certificate and signing time |
| verifier trusts the public key file | verifier checks the certificate chain and revocation status |

Sources:
- <https://en.wikipedia.org/wiki/Public_key_infrastructure> — public key infrastructure
- <https://en.wikipedia.org/wiki/X.509> — X.509 certificates
- <https://pki.gov.kz> — National Certification Authority of the Republic of Kazakhstan (НУЦ РК)
- Law of the Republic of Kazakhstan No. 370-II "On Electronic Document and Electronic Digital Signature", 7 January 2003

## 8. Parameters

| Parameter | This program |
|---|---|
| Scheme | RSASSA-PKCS1-v1_5 (`SHA256withRSA`) |
| Hash function | SHA-256 (`sha256.py`) |
| Modulus `n` | 2048 bits (`k` = 256 bytes) |
| Public exponent `e` | 65537 |
| Encoded block | `00 01 FF…FF 00` + 19-byte DigestInfo + 32-byte digest |
| `FF` padding length | `k − 54` = 202 bytes |
| Signature length | 256 bytes (512 hex characters) |
| Deterministic | yes — same key and document give the same signature |
| Key files | `sign_public_key.txt`, `sign_private_key.txt` (separate from the encryption keys) |

## 9. Security notes

- **Protect the private key.** Whoever has it can sign in the owner's name. This program stores it unencrypted, which is acceptable only for learning; real systems encrypt it with a password (PKCS #12) or keep it on a token that never releases it.
- **Separate keys.** A key used for signing should not be used for decryption: decrypting a chosen "ciphertext" is the same operation as signing it.
- **Hash strength.** A signature is only as strong as the hash: a collision `H(m1) = H(m2)` turns a signature on `m1` into one on `m2`. MD5- and SHA-1-based signatures are no longer accepted for this reason.
- **Strict verification.** Always compare the full encoded block (Section 6); never parse the decrypted block leniently.
- **PSS.** RSASSA-PKCS1-v1_5 has no known practical attack when implemented correctly, but **RSASSA-PSS** (RFC 8017, Section 8.1) is randomised, has a security proof and is preferred for new designs.
- **Fault attacks.** If one of the two CRT halves is computed wrongly (hardware fault), the faulty signature reveals `p` or `q` (Boneh–DeMillo–Lipton). Production libraries verify each signature before releasing it.

Sources:
- <https://datatracker.ietf.org/doc/html/rfc8017> — RFC 8017, Section 8 (signature schemes, PSS recommended for new applications)
- <https://doi.org/10.6028/NIST.FIPS.186-5> — FIPS 186-5: RSA signature requirements
- <https://en.wikipedia.org/wiki/SHA-1#SHAttered_%E2%80%93_first_public_collision> — practical SHA-1 collision
- D. Boneh, R. DeMillo, R. Lipton, "On the Importance of Checking Cryptographic Protocols for Faults", *EUROCRYPT 1997*

## 10. Reference list

1. K. Moriarty, B. Kaliski, J. Jonsson, A. Rusch, *RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2*, 2016. <https://datatracker.ietf.org/doc/html/rfc8017>
2. NIST, *FIPS PUB 186-5: Digital Signature Standard (DSS)*, 2023. <https://doi.org/10.6028/NIST.FIPS.186-5>
3. NIST, *FIPS PUB 180-4: Secure Hash Standard (SHS)*, 2015. <https://doi.org/10.6028/NIST.FIPS.180-4>
4. R. L. Rivest, A. Shamir, L. Adleman, "A Method for Obtaining Digital Signatures and Public-Key Cryptosystems", *Communications of the ACM* 21(2), 1978.
5. D. Boneh, R. DeMillo, R. Lipton, "On the Importance of Checking Cryptographic Protocols for Faults", *EUROCRYPT 1997*.
6. Law of the Republic of Kazakhstan No. 370-II "On Electronic Document and Electronic Digital Signature", 2003.
7. National Certification Authority of the Republic of Kazakhstan. <https://pki.gov.kz>
8. Wikipedia: [Digital signature](https://en.wikipedia.org/wiki/Digital_signature), [RSA (cryptosystem)](https://en.wikipedia.org/wiki/RSA_(cryptosystem)), [Public key infrastructure](https://en.wikipedia.org/wiki/Public_key_infrastructure), [X.509](https://en.wikipedia.org/wiki/X.509), [X.690 (DER)](https://en.wikipedia.org/wiki/X.690)
