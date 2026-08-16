import os
import argparse
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from dotenv import load_dotenv

load_dotenv()

KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537

def generate_rsa_keypair(output_dir: str, name: str, password: bytes = None):
    """Generates an RSA keypair and saves them to the given directory."""
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE,
        backend=default_backend()
    )

    # Secure the private key
    encryption_alg = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    
    priv_path = os.path.join(output_dir, f"{name}_private_key.pem")
    with open(priv_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=encryption_alg
            )
        )

    # Save public key
    pub_path = os.path.join(output_dir, f"{name}_public_key.pem")
    public_key = private_key.public_key()
    with open(pub_path, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    
    print(f"Keys generated and saved in {output_dir}")

def rsa_encrypt(public_key_file: str, input_file: str, output_file: str):
    with open(public_key_file, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read(), backend=default_backend())

    with open(input_file, "rb") as f:
        plaintext = f.read()

    ciphertext = public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    with open(output_file, "wb") as f:
        f.write(ciphertext)
    print(f"Successfully encrypted {input_file} -> {output_file}")

def rsa_decrypt(private_key_file: str, encrypted_file: str, output_file: str, password: bytes = None):
    with open(private_key_file, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=password, backend=default_backend())

    with open(encrypted_file, "rb") as f:
        ciphertext = f.read()

    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    with open(output_file, "wb") as f:
        f.write(plaintext)
    print(f"Successfully decrypted {encrypted_file} -> {output_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RSA Encryption/Decryption Tool")
    parser.add_argument("mode", choices=["generate", "encrypt", "decrypt"], help="Mode of operation")
    parser.add_argument("--name", default="key", help="Name prefix for key generation")
    parser.add_argument("--outdir", default="../data", help="Output directory for keys")
    parser.add_argument("--pubkey", help="Public key file for encryption")
    parser.add_argument("--privkey", help="Private key file for decryption")
    parser.add_argument("--input", help="Input file")
    parser.add_argument("--output", help="Output file")

    args = parser.parse_args()

    # Load password from env for securing the private key
    pwd_env = os.getenv("RSA_PRIVATE_KEY_PASSWORD")
    password = pwd_env.encode() if pwd_env else None

    if args.mode == "generate":
        generate_rsa_keypair(args.outdir, args.name, password)
    elif args.mode == "encrypt":
        if not args.pubkey or not args.input or not args.output:
            parser.error("encrypt mode requires --pubkey, --input, and --output")
        rsa_encrypt(args.pubkey, args.input, args.output)
    elif args.mode == "decrypt":
        if not args.privkey or not args.input or not args.output:
            parser.error("decrypt mode requires --privkey, --input, and --output")
        rsa_decrypt(args.privkey, args.input, args.output, password)
