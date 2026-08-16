import os
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Generate Diffie-Hellman parameters (Standard instead of hardcoded prime)
def generate_dh_parameters():
    print("Generating DH parameters (this may take a few seconds)...")
    parameters = dh.generate_parameters(generator=2, key_size=2048, backend=default_backend())
    return parameters

def generate_dh_keys(parameters):
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key

def compute_shared_key(private_key, other_public_key):
    shared_secret = private_key.exchange(other_public_key)

    # Derive a symmetric key from the shared secret using HKDF
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"handshake data",
        backend=default_backend()
    ).derive(shared_secret)

    return derived_key

def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    
    padder = padding.PKCS7(128).padder()
    padded_plaintext = padder.update(plaintext) + padder.finalize()
    
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    return iv + ciphertext

def aes_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    iv = ciphertext[:16]
    actual_ciphertext = ciphertext[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    padded_plaintext = decryptor.update(actual_ciphertext) + decryptor.finalize()
    
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    
    return plaintext

if __name__ == "__main__":
    print("--- Diffie-Hellman Key Exchange Demo ---")
    
    parameters = generate_dh_parameters()

    print("\nParty A generating keys...")
    private_key_a, public_key_a = generate_dh_keys(parameters)

    print("Party B generating keys...")
    private_key_b, public_key_b = generate_dh_keys(parameters)

    print("\nExchanging public keys and computing shared keys...")
    shared_key_a = compute_shared_key(private_key_a, public_key_b)
    shared_key_b = compute_shared_key(private_key_b, public_key_a)

    assert shared_key_a == shared_key_b, "Shared keys do not match!"
    print(f"Shared key successfully established: {shared_key_a.hex()}")

    message = b"This is a secret message secured by standard DH and AES-CBC."
    print(f"\nOriginal Message: {message.decode()}")

    ciphertext = aes_encrypt(shared_key_a, message)
    print(f"Encrypted Message (Hex): {ciphertext.hex()}")

    decrypted_message = aes_decrypt(shared_key_b, ciphertext)
    print(f"Decrypted Message: {decrypted_message.decode()}")

    assert message == decrypted_message, "Decryption failed!"
    print("\nEncryption and decryption successful.")
