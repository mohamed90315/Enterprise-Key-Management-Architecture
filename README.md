# Crypto-Project

This repository contains the advanced implementations for the Cryptography Final Project. It focuses on modern, secure cryptographic architectures and key management.

## Core Features
1. **Diffie-Hellman Key Exchange (`dh/`)**: Implements a secure DH exchange utilizing the `cryptography` library's standard parameters, HKDF for secure key derivation, and AES-CBC with PKCS#7 padding for message encryption.
2. **Key Distribution Center (`kdc/`)**: Simulates a trusted third-party KDC. Issues secure session tickets between parties using Authenticated Encryption (**AES-GCM**).
3. **RSA Tool (`rsa/`)**: A robust command-line tool for generating secure 2048-bit RSA key pairs, encrypting files using OAEP padding, and decrypting them. It supports password-protecting private keys.
4. **DES File Encryption (`des/`)**: An educational module for encrypting binary files using DES in CBC mode. *(Note: DES is considered insecure for modern applications and is provided here for academic purposes).*

## Prerequisites

- **Python 3.8+**
- Installed dependencies from `requirements.txt`.

## Secure Local Setup

1. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Environment Configuration:**
   Copy the `.env.example` to `.env` and fill in the required secure parameters.
   ```bash
   cp .env.example .env
   ```
   **Important `.env` Variables:**
   - `KDC_MASTER_KEY`: Your secure master key for the KDC backend.
   - `RSA_PRIVATE_KEY_PASSWORD`: Password to secure your locally generated RSA private keys.

## Usage Examples

### RSA Key Generation & Encryption
```bash
# Generate a new keypair
python src/rsa/rsa_tool.py generate --name userA --outdir ./data

# Encrypt a file
python src/rsa/rsa_tool.py encrypt --pubkey ./data/userA_public_key.pem --input ./data/secret.txt --output ./data/secret.enc
```

### Key Distribution Center (KDC)
```bash
# Run the KDC simulation
python src/kdc/kdc.py
```

### Diffie-Hellman Exchange
```bash
# Run the DH simulation
python src/dh/dh.py
```
