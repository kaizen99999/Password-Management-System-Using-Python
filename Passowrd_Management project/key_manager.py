import os
import base64
import hashlib
import secrets
import hmac

from cryptography.fernet import Fernet, InvalidToken


class KeyManager:

    ITERATIONS = 600000

    # Generate a random vault encryption key
    def generate_vault_key(self):

        return Fernet.generate_key()

    # Generate encryption key from password
    def derive_key(self, password, salt):

        key = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            self.ITERATIONS
        )

        return base64.urlsafe_b64encode(key)

    # Encrypt vault key using master password
    def protect_vault_key(self, vault_key, password):

        salt = os.urandom(16)

        derived_key = self.derive_key(password, salt)

        cipher = Fernet(derived_key)

        encrypted_key = cipher.encrypt(vault_key)

        return salt, encrypted_key

    # Recover vault key using master password
    def recover_vault_key(self, encrypted_key, password, salt):

        derived_key = self.derive_key(password, salt)

        cipher = Fernet(derived_key)

        return cipher.decrypt(encrypted_key)

    # Generate recovery key
    def generate_recovery_key(self):

        return secrets.token_urlsafe(32)

    # Protect vault key using recovery key
    def protect_with_recovery_key(self, vault_key, recovery_key):

        salt = os.urandom(16)

        derived_key = self.derive_key(recovery_key, salt)

        cipher = Fernet(derived_key)

        encrypted_key = cipher.encrypt(vault_key)

        return salt, encrypted_key

    # Recover vault key using recovery key
    def recover_with_recovery_key(
        self,
        encrypted_key,
        recovery_key,
        salt
    ):

        derived_key = self.derive_key(recovery_key, salt)

        cipher = Fernet(derived_key)

        return cipher.decrypt(encrypted_key)

    # Generate security answer salt
    def generate_security_salt(self):

        return os.urandom(16)

    # Hash security answer
    def hash_security_answer(self, answer, salt):

        normalized_answer = answer.strip().casefold()

        return hashlib.pbkdf2_hmac(
            "sha256",
            normalized_answer.encode("utf-8"),
            salt,
            self.ITERATIONS
        )

    # Verify security answer
    def verify_security_answer(self, answer, salt, stored_hash):

        entered_hash = self.hash_security_answer(
            answer,
            salt
        )

        return hmac.compare_digest(
            entered_hash,
            stored_hash
        )