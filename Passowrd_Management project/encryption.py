import os
import base64
import hashlib

from cryptography.fernet import Fernet


class EncryptionManager:

    def __init__(self, master_password, salt=None):

        self.salt = salt or os.urandom(16)

        key = hashlib.pbkdf2_hmac(
            "sha256",
            master_password.encode(),
            self.salt,
            600000
        )

        self.key = base64.urlsafe_b64encode(key)
        self.cipher = Fernet(self.key)

    def encrypt_data(self, data):

        encrypted = self.cipher.encrypt(data.encode())

        return encrypted

    def decrypt_data(self, encrypted_data):

        decrypted = self.cipher.decrypt(encrypted_data)

        return decrypted.decode()

    def get_salt(self):

        return self.salt