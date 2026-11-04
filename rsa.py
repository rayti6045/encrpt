# Educational implementation of the RSA public-key cryptosystem (PKCS #1 v2.2, RFC 8017).
# Algorithm descriptions: see README_RSA.md

import math
import secrets

# Public exponent: the prime 2^16 + 1, used by almost all real RSA keys.
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 3.1: RSA public key
# https://doi.org/10.6028/NIST.FIPS.186-5 - FIPS 186-5: e must be odd and 2^16 < e < 2^256
E = 65537

# Modulus size in bits. 2048 bits is the minimum size recommended today.
# https://doi.org/10.6028/NIST.SP.800-57pt1r5 - NIST SP 800-57 Part 1 Rev. 5: key sizes and security strength
KEY_BITS = 2048

# Small odd primes for a quick trial division before the slower Miller-Rabin test.
SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p ** 0.5) + 1, 2))]

PUBLIC_KEY_FILE = "public_key.txt"
PRIVATE_KEY_FILE = "private_key.txt"


# Miller-Rabin probabilistic primality test: a composite number passes one round with
# probability at most 1/4, so 40 random rounds leave an error probability below 2^-80.
# https://en.wikipedia.org/wiki/Miller%E2%80%93Rabin_primality_test - the test and its error bound
def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p

    # write n - 1 = 2^s * d with d odd
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # random base in [2, n - 2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # a is a witness: n is composite
    return True


# Random prime of exactly `bits` bits. The two top bits are set so that the product of two
# such primes has exactly 2 * bits bits; gcd(e, p - 1) = 1 is needed so that d exists.
# https://doi.org/10.6028/NIST.FIPS.186-5 - FIPS 186-5 Appendix A.1: generation of RSA key pairs
def generate_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        # e is prime, so gcd(e, p - 1) = 1 exactly when p mod e != 1
        if candidate % E != 1 and is_probable_prime(candidate):
            return candidate


# Extended Euclidean algorithm: returns (g, x, y) with a*x + b*y = g = gcd(a, b).
# https://en.wikipedia.org/wiki/Extended_Euclidean_algorithm - the algorithm and modular inverses
def extended_gcd(a, b):
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q = a // b
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def mod_inverse(a, m):
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError("inverse does not exist")
    return x % m


# Key generation: n = p*q, d = e^-1 mod lcm(p-1, q-1). The private key also stores the
# CRT values dP, dQ and qInv, which make decryption about four times faster.
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 3.1-3.2: RSA public and private keys
# https://doi.org/10.6028/NIST.FIPS.186-5 - FIPS 186-5 Appendix A.1: |p - q| and d size checks
def generate_keypair(bits=KEY_BITS):
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if abs(p - q) <= 1 << max(half - 100, 0):
            continue  # p and q too close: n could be factored with Fermat's method
        lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)  # Carmichael function of n
        d = mod_inverse(E, lam)
        if d <= 1 << half:
            continue  # very small d is insecure
        break

    n = p * q
    public_key = {"n": n, "e": E}
    private_key = {
        "n": n, "e": E, "d": d, "p": p, "q": q,
        "dp": d % (p - 1), "dq": d % (q - 1), "qinv": mod_inverse(q, p),
    }
    return public_key, private_key


# Keys are stored as text files with one "name = hex value" line per number.
def save_key(key, path):
    with open(path, "w") as file:
        for name, value in key.items():
            file.write(f"{name} = {value:x}\n")


def load_key(path):
    key = {}
    with open(path) as file:
        for line in file:
            if "=" in line:
                name, value = line.split("=")
                key[name.strip()] = int(value.strip(), 16)
    return key


# Conversions between byte strings and integers (big-endian).
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 4.1 (I2OSP) and Sec. 4.2 (OS2IP)
def i2osp(x, length):
    return x.to_bytes(length, "big")


def os2ip(data):
    return int.from_bytes(data, "big")


def byte_length(n):
    return (n.bit_length() + 7) // 8


# RSA public-key operation: c = m^e mod n (RSAEP; the same formula is RSAVP1 for signatures).
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 5.1.1: RSAEP, Sec. 5.2.2: RSAVP1
def rsa_public(m, public_key):
    n = public_key["n"]
    if not 0 <= m < n:
        raise ValueError("representative out of range")
    return pow(m, public_key["e"], n)


# RSA private-key operation: m = c^d mod n, computed with the Chinese Remainder Theorem
# (RSADP; the same formula is RSASP1 for signatures).
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 5.1.2: RSADP, Sec. 5.2.1: RSASP1
# https://en.wikipedia.org/wiki/RSA_(cryptosystem)#Using_the_Chinese_remainder_algorithm - CRT decryption
def rsa_private(c, private_key):
    if not 0 <= c < private_key["n"]:
        raise ValueError("representative out of range")
    p, q = private_key["p"], private_key["q"]
    m1 = pow(c, private_key["dp"], p)
    m2 = pow(c, private_key["dq"], q)
    h = private_key["qinv"] * (m1 - m2) % p
    return m2 + h * q


# RSAES-PKCS1-v1_5 encryption: EM = 0x00 || 0x02 || PS || 0x00 || M, where PS is at least
# 8 random non-zero bytes. The random padding makes the same message encrypt differently each time.
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 7.2.1: RSAES-PKCS1-v1_5 encryption
def encrypt(message, public_key):
    k = byte_length(public_key["n"])
    if len(message) > k - 11:
        raise ValueError(f"message too long (at most {k - 11} bytes)")
    ps = bytes(secrets.randbelow(255) + 1 for _ in range(k - len(message) - 3))
    em = b"\x00\x02" + ps + b"\x00" + message
    c = rsa_public(os2ip(em), public_key)
    return i2osp(c, k)


# RSAES-PKCS1-v1_5 decryption: undo the RSA operation, check the padding, return M.
# Every failure gives the same error so that the program does not tell an attacker why it failed.
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 7.2.2: RSAES-PKCS1-v1_5 decryption
def decrypt(ciphertext, private_key):
    k = byte_length(private_key["n"])
    if len(ciphertext) != k:
        raise ValueError("decryption error")
    c = os2ip(ciphertext)
    if c >= private_key["n"]:
        raise ValueError("decryption error")
    em = i2osp(rsa_private(c, private_key), k)
    separator = em.find(b"\x00", 2)
    if em[0] != 0 or em[1] != 2 or separator < 10:
        raise ValueError("decryption error")
    return em[separator + 1:]


def main():
    while True:
        print("\n1. Generate key pair")
        print("2. Encrypt text")
        print("3. Decrypt text")
        print("4. Exit")
        choice = input("Choose an option: ")

        if choice == "1":
            print(f"Generating a {KEY_BITS}-bit key pair...")
            public_key, private_key = generate_keypair()
            save_key(public_key, PUBLIC_KEY_FILE)
            save_key(private_key, PRIVATE_KEY_FILE)
            print(f"Public key saved to {PUBLIC_KEY_FILE}")
            print(f"Private key saved to {PRIVATE_KEY_FILE}")

        elif choice == "2":
            try:
                public_key = load_key(PUBLIC_KEY_FILE)
            except OSError:
                print("Cannot read public key. Generate a key pair first.")
                continue
            text = input("Enter text: ").encode()
            try:
                ciphertext = encrypt(text, public_key)
            except ValueError as error:
                print(f"Error: {error}")
                continue
            print("\nCiphertext (hex):")
            print(ciphertext.hex())

        elif choice == "3":
            try:
                private_key = load_key(PRIVATE_KEY_FILE)
            except OSError:
                print("Cannot read private key. Generate a key pair first.")
                continue
            try:
                ciphertext = bytes.fromhex(input("Enter ciphertext (hex): ").strip())
                text = decrypt(ciphertext, private_key)
            except ValueError:
                print("Decryption error.")
                continue
            print("\nPlaintext:")
            print(text.decode(errors="replace"))

        elif choice == "4":
            break

        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
