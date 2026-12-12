from cryptography.fernet import Fernet, InvalidToken

from database import DatabaseManager
from key_manager import KeyManager


class VaultManager:

    def __init__(self, master_password, db):

        self.db = db
        self.key_manager = KeyManager()

        metadata = self.db.get_vault_metadata()

        if metadata is None:
            raise ValueError("Vault has not been initialized.")

        master_key_salt = metadata[3]
        encrypted_vault_key = metadata[4]

        if not master_key_salt or not encrypted_vault_key:
            raise ValueError(
                "Vault encryption key is not initialized."
            )

        try:
            self.vault_key = self.key_manager.recover_vault_key(
                encrypted_vault_key,
                master_password,
                master_key_salt
            )

        except InvalidToken:
            raise ValueError("Invalid master password.")

        self.cipher = Fernet(self.vault_key)

    # ENCRYPT DATA

    def encrypt_data(self, data):

        return self.cipher.encrypt(
            data.encode("utf-8")
        )

    # DECRYPT DATA

    def decrypt_data(self, encrypted_data):

        return self.cipher.decrypt(
            encrypted_data
        ).decode("utf-8")

    # ADD CREDENTIAL

    def add_credential(self, website, username, password):

        if not website.strip() or not username.strip() or not password:
            raise ValueError("All fields are required.")

        encrypted_website = self.encrypt_data(website)
        encrypted_username = self.encrypt_data(username)
        encrypted_password = self.encrypt_data(password)

        self.db.add_credential(
            encrypted_website,
            encrypted_username,
            encrypted_password
        )

        return "Credential saved successfully!"

    # VIEW CREDENTIALS

    def view_credentials(self):

        records = self.db.get_credentials()

        credentials = []

        for record in records:

            credential = {
                "id": record[0],
                "website": self.decrypt_data(record[1]),
                "username": self.decrypt_data(record[2]),
                "password": self.decrypt_data(record[3]),
                "created_at": record[4]
            }

            credentials.append(credential)

        return credentials

    # SEARCH CREDENTIALS

    def search_credentials(self, keyword):

        credentials = self.view_credentials()

        return [
            item for item in credentials
            if keyword.casefold() in item["website"].casefold()
        ]

    # DELETE CREDENTIAL

    def delete_credential(self, credential_id):

        return self.db.delete_credential(credential_id)

    # UPDATE CREDENTIAL

    def update_credential(
        self,
        credential_id,
        website,
        username,
        password
    ):

        if not website.strip() or not username.strip() or not password:
            raise ValueError("All fields are required.")

        encrypted_website = self.encrypt_data(website)
        encrypted_username = self.encrypt_data(username)
        encrypted_password = self.encrypt_data(password)

        return self.db.update_credential(
            credential_id,
            encrypted_website,
            encrypted_username,
            encrypted_password
        )

    # CHANGE MASTER PASSWORD

    def change_master_password(self, new_password):

        if not new_password:
            raise ValueError("New master password is required.")

        salt, encrypted_key = (
            self.key_manager.protect_vault_key(
                self.vault_key,
                new_password
            )
        )

        self.db.update_master_password(
            new_password,
            salt,
            encrypted_key
        )

        return "Master password changed successfully!"

    # SET UP RECOVERY

    def setup_recovery(self, question, answer):

        if not question.strip() or not answer.strip():
            raise ValueError(
                "Security question and answer are required."
            )

        recovery_key = self.key_manager.generate_recovery_key()

        answer_salt = self.key_manager.generate_security_salt()

        answer_hash = self.key_manager.hash_security_answer(
            answer,
            answer_salt
        )

        recovery_salt, encrypted_key = (
            self.key_manager.protect_with_recovery_key(
                self.vault_key,
                recovery_key
            )
        )

        self.db.save_recovery_information(
            question.strip(),
            answer_salt,
            answer_hash,
            recovery_salt,
            encrypted_key
        )

        # Display this key to the user ONCE.
        # The application must not store it in plaintext.

        return recovery_key

    # RESET MASTER PASSWORD USING RECOVERY

    def reset_master_password(
        self,
        new_password,
        recovery_key,
        security_answer
    ):

        if not new_password or not recovery_key or not security_answer:
            raise ValueError("All recovery fields are required.")

        recovery_data = self.db.get_recovery_key_information(
            security_answer
        )

        if recovery_data is None:
            raise ValueError("Incorrect security answer.")

        recovery_salt, encrypted_key = recovery_data

        try:
            recovered_vault_key = (
                self.key_manager.recover_with_recovery_key(
                    encrypted_key,
                    recovery_key,
                    recovery_salt
                )
            )

        except InvalidToken:
            raise ValueError("Invalid recovery key.")

        salt, encrypted_master_key = (
            self.key_manager.protect_vault_key(
                recovered_vault_key,
                new_password
            )
        )

        self.db.update_master_password(
            new_password,
            salt,
            encrypted_master_key
        )

        return "Master password reset successfully!"