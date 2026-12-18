from math import log2
from collections import Counter

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)

import os


def calculate_entropy(data):
    if not data:
        return 0

    counts = Counter(data)
    length = len(data)

    entropy = 0

    for count in counts.values():
        probability = count / length

        entropy -= (
            probability * log2(probability)
        )

    return entropy


def encrypt_aes_block(block, key):
    cipher = Cipher(
        algorithms.AES(key),
        modes.ECB()
    )

    encryptor = cipher.encryptor()

    return (
        encryptor.update(block)
        + encryptor.finalize()
    )


def count_different_bits(first, second):
    different_bits = 0

    for first_byte, second_byte in zip(
        first,
        second
    ):
        xor_value = (
            first_byte ^ second_byte
        )

        different_bits += (
            xor_value.bit_count()
        )

    return different_bits


def run_analysis(message):
    if not message:
        raise ValueError(
            "Please enter a message."
        )

    message_bytes = message.encode(
        "utf-8"
    )

    # Entropy test
    entropy_key = AESGCM.generate_key(
        bit_length=256
    )

    entropy_aes = AESGCM(
        entropy_key
    )

    entropy_nonce = os.urandom(12)

    encrypted_data = entropy_aes.encrypt(
        entropy_nonce,
        message_bytes,
        None
    )

    ciphertext = encrypted_data[:-16]

    plaintext_entropy = (
        calculate_entropy(message_bytes)
    )

    ciphertext_entropy = (
        calculate_entropy(ciphertext)
    )

    # Avalanche test
    original_block = bytearray(16)

    bytes_to_copy = min(
        len(message_bytes),
        16
    )

    original_block[:bytes_to_copy] = (
        message_bytes[:bytes_to_copy]
    )

    modified_block = bytearray(
        original_block
    )

    # Change exactly one input bit
    modified_block[0] ^= 1

    original_block = bytes(
        original_block
    )

    modified_block = bytes(
        modified_block
    )

    key = AESGCM.generate_key(
        bit_length=256
    )

    original_ciphertext = (
        encrypt_aes_block(
            original_block,
            key
        )
    )

    modified_ciphertext = (
        encrypt_aes_block(
            modified_block,
            key
        )
    )

    changed_bits = count_different_bits(
        original_ciphertext,
        modified_ciphertext
    )

    total_bits = 128

    percentage = (
        changed_bits / total_bits
    ) * 100

    return {
        "original_message": message,

        "original_ciphertext":
            original_ciphertext.hex(),

        "modified_ciphertext":
            modified_ciphertext.hex(),

        "changed_bits":
            changed_bits,

        "total_bits":
            total_bits,

        "percentage":
            percentage,

        "plaintext_entropy":
            plaintext_entropy,

        "ciphertext_entropy":
            ciphertext_entropy
    }