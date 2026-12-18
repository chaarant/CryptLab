from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


def encrypt(message):
    key = AESGCM.generate_key(
        bit_length=256
    )

    aes = AESGCM(key)

    nonce = os.urandom(12)

    message_bytes = message.encode(
        "utf-8"
    )

    encrypted_data = aes.encrypt(
        nonce,
        message_bytes,
        None
    )

    ciphertext = encrypted_data[:-16]
    tag = encrypted_data[-16:]

    return {
        "key": key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag,
        "encrypted_data": encrypted_data
    }


def decrypt(key, nonce, encrypted_data):
    aes = AESGCM(key)

    decrypted_bytes = aes.decrypt(
        nonce,
        encrypted_data,
        None
    )

    return decrypted_bytes.decode(
        "utf-8"
    )