import os
import argparse
from dotenv import load_dotenv
from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

load_dotenv()

def generate_key() -> bytes:
    """Generate a random 8-byte key for DES CBC"""
    return get_random_bytes(8)

def encrypt_file(input_file: str, output_file: str, key: bytes):
    if not os.path.exists(input_file):
        raise FileNotFoundError(f"Input file not found: {input_file}")

    iv = get_random_bytes(DES.block_size)
    cipher = DES.new(key, DES.MODE_CBC, iv)

    with open(input_file, 'rb') as f:
        file_data = f.read()

    padded_data = pad(file_data, DES.block_size)
    encrypted_data = cipher.encrypt(padded_data)

    with open(output_file, 'wb') as f:
        f.write(iv)
        f.write(encrypted_data)
    
    print(f"File encrypted successfully: {output_file}")

def decrypt_file(encrypted_file: str, decrypted_file: str, key: bytes):
    if not os.path.exists(encrypted_file):
        raise FileNotFoundError(f"Encrypted file not found: {encrypted_file}")

    with open(encrypted_file, 'rb') as f:
        iv = f.read(DES.block_size)
        encrypted_data = f.read()

    cipher = DES.new(key, DES.MODE_CBC, iv)
    decrypted_data = cipher.decrypt(encrypted_data)

    try:
        unpadded_data = unpad(decrypted_data, DES.block_size)
    except ValueError:
        raise ValueError("Decryption failed: Incorrect key or corrupted data.")

    with open(decrypted_file, 'wb') as f:
        f.write(unpadded_data)

    print(f"File decrypted successfully: {decrypted_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DES CBC Encryption/Decryption")
    parser.add_argument("mode", choices=["encrypt", "decrypt"], help="Mode of operation")
    parser.add_argument("input_file", help="File to process")
    parser.add_argument("output_file", help="Output file path")
    
    args = parser.parse_args()
    
    # Get DES Key from environment or generate and save if not found
    key_hex = os.getenv("DES_KEY")
    if not key_hex:
        print("Warning: DES_KEY not found in .env. Using default key for demonstration.")
        key = b'01234567'
    else:
        key = key_hex.encode()[:8]

    if args.mode == "encrypt":
        encrypt_file(args.input_file, args.output_file, key)
    elif args.mode == "decrypt":
        decrypt_file(args.input_file, args.output_file, key)
