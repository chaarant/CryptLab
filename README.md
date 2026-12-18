# CryptLab

CryptLab is a small cryptography project I built to learn more about encryption, cryptanalysis, and the mathematics behind common cryptographic algorithms.

The project includes a Caesar cipher analyzer, an educational RSA implementation, AES-256-GCM encryption, security analysis tools, and basic performance benchmarking.

## Features

### Caesar Cipher

- Encrypts plaintext using a user-selected shift key
- Tests all 25 possible Caesar keys using brute force
- Scores possible plaintext results using common English words
- Predicts the most likely encryption key and original message

### RSA

- Generates an educational RSA key pair from two prime numbers
- Calculates the modulus `n` and Euler's totient `φ(n)`
- Selects a valid public exponent `e`
- Calculates the private exponent `d` using a modular inverse
- Encrypts and decrypts integer messages using modular exponentiation

The RSA implementation intentionally uses small numbers so the underlying mathematics can be viewed and experimented with. It is not intended for real-world data protection.

### AES-256-GCM

- Generates a 256-bit AES key
- Generates a fresh 12-byte nonce
- Encrypts text using AES-GCM
- Displays the ciphertext and authentication tag
- Decrypts the result to verify the original plaintext

AES encryption is implemented using Python's `cryptography` library rather than a custom implementation.

### Security Analysis

CryptLab includes two experiments for exploring properties of encrypted data.

**Avalanche Effect**

A single bit is changed in a 128-bit plaintext block. Both blocks are encrypted with the same AES-256 key, and the number of changed ciphertext bits is measured.

A raw AES block operation is used only for this experiment. ECB mode is not used for the main message encryption feature.

**Shannon Entropy**

The project calculates empirical Shannon entropy for plaintext and AES ciphertext to compare their observed byte distributions.

Entropy measurements from short samples can vary significantly, so these results are intended for experimentation rather than as a security test.

### Performance Benchmark

CryptLab measures the execution time of its Caesar, AES-256-GCM, and educational RSA encryption operations over repeated runs.

These results are not intended to be a standardized performance comparison. Each implementation performs different work, and the RSA demonstration uses very small integers rather than production-size RSA keys.

## Project Structure

```text
CryptLab/
├── app.py
├── crypto/
│   ├── __init__.py
│   ├── aes.py
│   ├── analysis.py
│   ├── caesar.py
│   └── rsa.py
├── templates/
│   └── index.html
├── requirements.txt
└── README.md
