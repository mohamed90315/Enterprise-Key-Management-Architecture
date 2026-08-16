import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def generate_key():
    """Generates a 256-bit AES key"""
    return AESGCM.generate_key(bit_length=256)

def aes_gcm_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Authenticated encryption using AES-GCM"""
    aesgcm = AESGCM(key)
    nonce = os.urandom(12) # 96-bit nonce for GCM
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext

def aes_gcm_decrypt(key: bytes, ciphertext_with_nonce: bytes) -> bytes:
    """Authenticated decryption using AES-GCM"""
    nonce = ciphertext_with_nonce[:12]
    ciphertext = ciphertext_with_nonce[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

class KDC:
    def __init__(self):
        self.keys = {}

    def register_user(self, user_id: str):
        """Register a user and generate a unique key for them."""
        self.keys[user_id] = generate_key()

    def get_key(self, user_id: str) -> bytes:
        """Retrieve the symmetric key for a user."""
        if user_id not in self.keys:
            raise ValueError(f"User {user_id} not registered.")
        return self.keys[user_id]

    def generate_session_key(self, user_a: str, user_b: str):
        """Generate a session key and return it along with tickets for both users."""
        session_key = generate_key()

        # Encrypt session key for Alice (Ticket A)
        key_a = self.get_key(user_a)
        ticket_a = aes_gcm_encrypt(key_a, session_key)

        # Encrypt session key for Bob (Ticket B)
        key_b = self.get_key(user_b)
        ticket_b = aes_gcm_encrypt(key_b, session_key)

        return session_key, ticket_a, ticket_b

def main():
    kdc = KDC()

    # Register users Alice and Bob
    kdc.register_user("Alice")
    kdc.register_user("Bob")

    print("Users Alice and Bob registered with the KDC.")

    # Alice requests to communicate with Bob
    print("\nAlice requests a session key to communicate with Bob.")
    session_key, ticket_a, ticket_b = kdc.generate_session_key("Alice", "Bob")

    print(f"\n[KDC -> Alice] Session Key: {session_key.hex()}")
    print(f"[KDC -> Alice] Ticket for Alice (AES-GCM): {ticket_a.hex()}")
    print(f"[KDC -> Alice] Ticket for Bob (AES-GCM): {ticket_b.hex()}")

    # Alice sends Bob the ticket encrypted for him
    print("\n[Alice -> Bob] Alice sends Bob his ticket.")

    # Bob decrypts the ticket to retrieve the session key
    key_b = kdc.get_key("Bob")
    
    try:
        decrypted_session_key = aes_gcm_decrypt(key_b, ticket_b)
        print(f"\n[Bob] Bob successfully decrypted the session key: {decrypted_session_key.hex()}")
        
        assert session_key == decrypted_session_key, "Session keys do not match!"
        print("[System] Success: Both Alice and Bob now share the same authenticated session key.")
    except Exception as e:
        print(f"Decryption failed: {e}")

if __name__ == "__main__":
    main()
