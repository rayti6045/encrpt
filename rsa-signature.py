# Educational implementation of RSA digital signatures (RSASSA-PKCS1-v1_5 with SHA-256, RFC 8017).
# Algorithm descriptions: see README_RSA_SIGNATURE.md
# Uses rsa.py (key generation and the RSA operation) and sha256.py (the hash function).

from rsa import KEY_BITS, byte_length, generate_keypair, i2osp, load_key, os2ip, rsa_private, rsa_public, save_key
from sha256 import sha256

# A separate key pair is used for signing; one key should not be used for both encryption and signatures.
PUBLIC_KEY_FILE = "sign_public_key.txt"
PRIVATE_KEY_FILE = "sign_private_key.txt"

# DER encoding of the ASN.1 DigestInfo header for SHA-256: it tells the verifier which hash
# was used. The 32-byte digest follows it.
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 9.2, Note 1: DigestInfo prefixes
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


# EMSA-PKCS1-v1_5 encoding: EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo || H(M),
# where PS is a run of 0xFF bytes (at least 8) that fills EM up to the modulus length.
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 9.2: EMSA-PKCS1-v1_5
def emsa_pkcs1_v1_5_encode(message, em_len):
    digest = bytes.fromhex(sha256(message))
    t = SHA256_DIGEST_INFO + digest
    if em_len < len(t) + 11:
        raise ValueError("intended encoded message length too short")
    ps = b"\xff" * (em_len - len(t) - 3)
    return b"\x00\x01" + ps + b"\x00" + t


# Signing: encode the hash of the message, then apply the private-key operation s = EM^d mod n.
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 8.2.1: RSASSA-PKCS1-v1_5 signature generation
def sign(message, private_key):
    k = byte_length(private_key["n"])
    em = emsa_pkcs1_v1_5_encode(message, k)
    s = rsa_private(os2ip(em), private_key)
    return i2osp(s, k)


# Verification: apply the public-key operation EM' = s^e mod n, build the expected encoding
# from the message, and compare the two byte strings in full (no parsing of EM').
# https://datatracker.ietf.org/doc/html/rfc8017 - RFC 8017 Sec. 8.2.2: RSASSA-PKCS1-v1_5 signature verification
def verify(message, signature, public_key):
    n = public_key["n"]
    k = byte_length(n)
    if len(signature) != k:
        return False
    s = os2ip(signature)
    if s >= n:
        return False
    em = i2osp(rsa_public(s, public_key), k)
    return em == emsa_pkcs1_v1_5_encode(message, k)


def read_file(path):
    with open(path, "rb") as file:
        return file.read()


def main():
    while True:
        print("\n1. Generate signing key pair")
        print("2. Sign file")
        print("3. Verify signature")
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
                private_key = load_key(PRIVATE_KEY_FILE)
            except OSError:
                print("Cannot read private key. Generate a key pair first.")
                continue
            path = input("Enter file path: ")
            try:
                data = read_file(path)
            except OSError:
                print("Cannot read file.")
                continue
            signature = sign(data, private_key)
            with open(path + ".sig", "w") as file:
                file.write(signature.hex())
            print(f"\nSignature saved to {path}.sig")
            print(signature.hex())

        elif choice == "3":
            try:
                public_key = load_key(PUBLIC_KEY_FILE)
            except OSError:
                print("Cannot read public key.")
                continue
            path = input("Enter file path: ")
            sig_path = input(f"Enter signature path [{path}.sig]: ") or path + ".sig"
            try:
                data = read_file(path)
                signature = bytes.fromhex(read_file(sig_path).decode().strip())
            except (OSError, ValueError):
                print("Cannot read file or signature.")
                continue
            if verify(data, signature, public_key):
                print("\nSignature is VALID.")
            else:
                print("\nSignature is INVALID.")

        elif choice == "4":
            break

        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
