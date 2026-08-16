<div align="center">
  <h1>🏢 Enterprise Key Management Architecture</h1>
  <p><i>A production-grade simulation of secure key distribution and modern cryptographic protocols.</i></p>
</div>

> [!NOTE]
> This repository showcases the architectural implementation of secure communications, emphasizing authenticated key distribution, perfect forward secrecy, and robust asymmetric encryption standards.

---

## 📖 Overview

In modern distributed systems, securely exchanging and managing cryptographic keys is often more challenging than the encryption itself. This project simulates an enterprise-level Key Distribution Center (KDC) and demonstrates how entities can establish secure communication channels over untrusted networks using industry-standard protocols.

## 🔐 Core Architectures & Protocols

### 1. Key Distribution Center (KDC)
The KDC acts as a trusted third party that facilitates secure communication between users (e.g., Alice and Bob) by issuing session tickets.
* **Security Implementation**: Uses **AES-GCM (Galois/Counter Mode)**.
* **Why AES-GCM?**: Unlike traditional AES-CBC which requires a separate MAC (Message Authentication Code), GCM provides *Authenticated Encryption*. It guarantees both confidentiality and data authenticity, entirely eliminating the risk of Padding Oracle attacks against the distributed tickets.

### 2. Diffie-Hellman Key Exchange (DH)
Allows two parties to jointly establish a shared secret over an insecure channel without any prior secrets.
* **Security Implementation**: Utilizes the `cryptography` library's standard 2048-bit parameter generation rather than insecure, hardcoded primes.
* **Key Derivation**: The raw shared mathematical secret is passed through **HKDF (HMAC-based Extract-and-Expand Key Derivation Function)** using SHA-256 to derive a cryptographically strong, uniformly distributed symmetric key for subsequent AES-CBC encryption.

### 3. RSA Public-Key Infrastructure
A robust command-line tool for generating 2048-bit RSA key pairs and performing asymmetric file encryption.
* **Padding Mechanism**: Implements **OAEP (Optimal Asymmetric Encryption Padding)** with MGF1 and SHA-256. OAEP prevents deterministic vulnerabilities inherent in raw RSA (where encrypting the same plaintext always yields the same ciphertext).
* **Key Security**: Enforces password-based encryption for generated `.pem` private keys via environment variables, preventing plaintext key compromise on the host machine.

### Protocol Comparison Summary

| Protocol | Primary Purpose | Cryptographic Basis | Security Highlights |
| :--- | :--- | :--- | :--- |
| **KDC (AES-GCM)** | Centralized Session Management | Symmetric | Authenticated Encryption; mitigates ciphertext manipulation. |
| **Diffie-Hellman** | Decentralized Key Agreement | Discrete Logarithm | HKDF key derivation; lays foundation for Perfect Forward Secrecy. |
| **RSA (OAEP)** | Asymmetric File Encryption | Integer Factorization | Randomized padding (OAEP); password-protected private keys. |

> [!IMPORTANT]
> **Educational Notice**: This repository also contains an educational `des_cbc.py` module to demonstrate legacy file encryption mechanisms. **DES is cryptographically broken** due to its 56-bit key length and should never be used in modern production environments.

---

## 🛠️ Secure Local Setup

1. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Environment Configuration:**
   Copy the `.env.example` to `.env` and configure your secure variables.
   ```bash
   cp .env.example .env
   ```
   **Critical `.env` Variables:**
   - `KDC_MASTER_KEY`: Your secure master key for the KDC backend.
   - `RSA_PRIVATE_KEY_PASSWORD`: The password used to symmetrically encrypt your local RSA private keys.

## 🚀 Usage Examples

All modules are driven by robust `argparse` command-line interfaces.

**1. Key Distribution Center (KDC) Simulation:**
```bash
# Watch the automated registration, ticket distribution, and authenticated decryption
python src/kdc/kdc.py
```

**2. Diffie-Hellman Exchange:**
```bash
# Simulates the parameter generation, mathematical exchange, and HKDF key derivation
python src/dh/dh.py
```

**3. RSA Key Generation & Encryption:**
```bash
# Generate a password-protected keypair
python src/rsa/rsa_tool.py generate --name userA --outdir ./data

# Securely encrypt a local file using the generated public key
python src/rsa/rsa_tool.py encrypt --pubkey ./data/userA_public_key.pem --input ./data/secret.txt --output ./data/secret.enc
```
