# Educational implementation of the ChaCha20 stream cipher (RFC 8439).
# Algorithm descriptions: see README_CHACHA20.md

import secrets
import struct

# Sizes in bytes: 256-bit key, 96-bit nonce, 512-bit keystream block.
# https://datatracker.ietf.org/doc/html/rfc8439 - RFC 8439 Sec. 2.3: the ChaCha20 block function
KEY_SIZE = 32
NONCE_SIZE = 12
BLOCK_SIZE = 64

# "ChaCha20" means 20 rounds = 10 double rounds (column round + diagonal round).
ROUNDS = 20

# The four constant words: the ASCII text "expand 32-byte k" read as little-endian numbers.
# https://datatracker.ietf.org/doc/html/rfc8439 - RFC 8439 Sec. 2.3: initial state
CONSTANTS = struct.unpack("<4I", b"expand 32-byte k")

# Block counter value of the first block of a message (as in the RFC 8439 encryption example).
INITIAL_COUNTER = 1

KEY_FILE = "chacha20_key.txt"


# Cyclic left rotation of a 32-bit word.
def rotl32(x, count):
    return ((x << count) | (x >> (32 - count))) & 0xFFFFFFFF


# Quarter round: mixes four words of the state using only addition mod 2^32, XOR and rotation (ARX).
# https://datatracker.ietf.org/doc/html/rfc8439 - RFC 8439 Sec. 2.1: the ChaCha quarter round
# https://cr.yp.to/chacha/chacha-20080128.pdf - D. J. Bernstein: ChaCha, a variant of Salsa20
def quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotl32(state[b] ^ state[c], 7)


# Block function: builds the 4x4 state from constants, key, counter and nonce, applies
# 20 rounds, adds the initial state and returns 64 bytes of keystream.
# https://datatracker.ietf.org/doc/html/rfc8439 - RFC 8439 Sec. 2.3: the ChaCha20 block function
def chacha20_block(key, counter, nonce):
    initial = list(CONSTANTS)
    initial += struct.unpack("<8I", key)
    initial.append(counter)
    initial += struct.unpack("<3I", nonce)

    state = initial.copy()
    for _ in range(ROUNDS // 2):
        # column round
        quarter_round(state, 0, 4, 8, 12)
        quarter_round(state, 1, 5, 9, 13)
        quarter_round(state, 2, 6, 10, 14)
        quarter_round(state, 3, 7, 11, 15)
        # diagonal round
        quarter_round(state, 0, 5, 10, 15)
        quarter_round(state, 1, 6, 11, 12)
        quarter_round(state, 2, 7, 8, 13)
        quarter_round(state, 3, 4, 9, 14)

    # without this addition the rounds could simply be run backwards to recover the key
    words = [(x + y) & 0xFFFFFFFF for x, y in zip(state, initial)]
    return struct.pack("<16I", *words)


# Encryption and decryption are the same operation: XOR the data with the keystream.
# https://datatracker.ietf.org/doc/html/rfc8439 - RFC 8439 Sec. 2.4: the ChaCha20 encryption algorithm
def chacha20_xor(data, key, nonce, counter=INITIAL_COUNTER):
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes")
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes")
    blocks = (len(data) + BLOCK_SIZE - 1) // BLOCK_SIZE
    if counter < 0 or counter + blocks > 1 << 32:
        raise ValueError("block counter out of range")

    result = bytearray()
    for i in range(blocks):
        keystream = chacha20_block(key, counter + i, nonce)
        chunk = data[i * BLOCK_SIZE:(i + 1) * BLOCK_SIZE]
        # zip stops at the shorter input, so the last block needs no padding
        result += bytes(x ^ y for x, y in zip(chunk, keystream))
    return bytes(result)


# A new random nonce for every message; it is not secret and is stored before the ciphertext.
# A (key, nonce) pair must never be used twice.
# https://datatracker.ietf.org/doc/html/rfc8439 - RFC 8439 Sec. 4: security considerations
def encrypt(message, key):
    nonce = secrets.token_bytes(NONCE_SIZE)
    return nonce + chacha20_xor(message, key, nonce)


def decrypt(data, key):
    if len(data) < NONCE_SIZE:
        raise ValueError("ciphertext too short")
    nonce, ciphertext = data[:NONCE_SIZE], data[NONCE_SIZE:]
    return chacha20_xor(ciphertext, key, nonce)


# The key is stored as a text file with one line of 64 hexadecimal characters.
def save_key(key, path):
    with open(path, "w") as file:
        file.write(key.hex() + "\n")


def load_key(path):
    with open(path) as file:
        key = bytes.fromhex(file.read().strip())
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes")
    return key


def main():
    while True:
        print("\n1. Generate key")
        print("2. Encrypt text")
        print("3. Decrypt text")
        print("4. Exit")
        choice = input("Choose an option: ")

        if choice == "1":
            save_key(secrets.token_bytes(KEY_SIZE), KEY_FILE)
            print(f"Key saved to {KEY_FILE}")

        elif choice in ("2", "3"):
            try:
                key = load_key(KEY_FILE)
            except (OSError, ValueError):
                print("Cannot read key. Generate a key first.")
                continue

            if choice == "2":
                text = input("Enter text: ").encode()
                print("\nCiphertext (hex, nonce first):")
                print(encrypt(text, key).hex())
            else:
                try:
                    data = bytes.fromhex(input("Enter ciphertext (hex): ").strip())
                    text = decrypt(data, key)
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
