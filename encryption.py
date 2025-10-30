import os
import base64
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

backend = default_backend()

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=backend
    )
    key = kdf.derive(password.encode('utf-8'))
    return key

def encrypt(data: str, key: bytes) -> str:
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    
    encrypted_data = aesgcm.encrypt(
        nonce=nonce,
        data=data.encode('utf-8'),
        associated_data=None
    )
    
    return base64.b64encode(nonce + encrypted_data).decode('utf-8')

def decrypt(encrypted_string: str, key: bytes) -> str:
    try:
        encrypted_data_with_nonce = base64.b64decode(encrypted_string)
        
        nonce = encrypted_data_with_nonce[:12]
        encrypted_data = encrypted_data_with_nonce[12:]
        
        aesgcm = AESGCM(key)
        
        decrypted_data = aesgcm.decrypt(
            nonce=nonce,
            data=encrypted_data,
            associated_data=None
        )
        
        return decrypted_data.decode('utf-8')
        
    except Exception as e:
        print(f"Decryption Error: {e}")
        return "[DECRYPTION FAILED: Invalid Master Password]"