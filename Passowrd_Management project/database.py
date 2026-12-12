
import sqlite3
import os
import hashlib
import hmac
import secrets

from datetime import datetime


class DatabaseManager:

    ITERATIONS = 600000

    def __init__(self, db_name="data/securevault.db"):

        directory = os.path.dirname(db_name)

        if directory:
            os.makedirs(directory, exist_ok=True)

        self.db_name = db_name

        self.create_tables()
        self.create_recovery_table()
        self.upgrade_schema()

    # DATABASE CONNECTION

    def connect(self):
        conn = sqlite3.connect(self.db_name)
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    # CREATE MAIN TABLES

    def create_tables(self):

        with self.connect() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_metadata (
                    id INTEGER PRIMARY KEY,
                    auth_salt BLOB NOT NULL,
                    password_verifier BLOB NOT NULL,
                    encryption_salt BLOB NOT NULL
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    website BLOB NOT NULL,
                    username BLOB NOT NULL,
                    password BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

    # CREATE RECOVERY TABLE

    def create_recovery_table(self):

        with self.connect() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS recovery_metadata (
                    id INTEGER PRIMARY KEY,
                    security_question TEXT NOT NULL,
                    answer_salt BLOB NOT NULL,
                    answer_hash BLOB NOT NULL,
                    recovery_salt BLOB NOT NULL,
                    encrypted_vault_key BLOB NOT NULL
                )
            """)

    # UPGRADE EXISTING DATABASE SCHEMA

    def upgrade_schema(self):

        with self.connect() as conn:

            columns = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(vault_metadata)"
                ).fetchall()
            }

            if "master_key_salt" not in columns:
                conn.execute("""
                    ALTER TABLE vault_metadata
                    ADD COLUMN master_key_salt BLOB
                """)

            if "encrypted_vault_key" not in columns:
                conn.execute("""
                    ALTER TABLE vault_metadata
                    ADD COLUMN encrypted_vault_key BLOB
                """)

    # PASSWORD HASHING

    @staticmethod
    def hash_password(password, salt):

        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            DatabaseManager.ITERATIONS
        )

    # CREATE VAULT

    def create_vault(
        self,
        master_password,
        master_key_salt,
        encrypted_vault_key
    ):

        auth_salt = secrets.token_bytes(16)
        encryption_salt = secrets.token_bytes(16)

        verifier = self.hash_password(
            master_password,
            auth_salt
        )

        with self.connect() as conn:

            conn.execute("""
                INSERT INTO vault_metadata (
                    id,
                    auth_salt,
                    password_verifier,
                    encryption_salt,
                    master_key_salt,
                    encrypted_vault_key
                )
                VALUES (1, ?, ?, ?, ?, ?)
            """, (
                auth_salt,
                verifier,
                encryption_salt,
                master_key_salt,
                encrypted_vault_key
            ))

    # GET VAULT METADATA

    def get_vault_metadata(self):

        with self.connect() as conn:

            return conn.execute("""
                SELECT
                    auth_salt,
                    password_verifier,
                    encryption_salt,
                    master_key_salt,
                    encrypted_vault_key
                FROM vault_metadata
                WHERE id = 1
            """).fetchone()

    # VERIFY MASTER PASSWORD

    def verify_master_password(self, master_password):

        metadata = self.get_vault_metadata()

        if metadata is None:
            return False

        auth_salt, stored_verifier = metadata[0:2]

        entered_verifier = self.hash_password(
            master_password,
            auth_salt
        )

        return hmac.compare_digest(
            entered_verifier,
            stored_verifier
        )

    # GET MASTER-PROTECTED VAULT KEY

    def get_master_key_information(self):

        metadata = self.get_vault_metadata()

        if metadata is None:
            return None

        return metadata[3], metadata[4]

    # CHANGE MASTER PASSWORD WRAPPER

    def update_master_password(
        self,
        new_password,
        master_key_salt,
        encrypted_vault_key
    ):

        auth_salt = secrets.token_bytes(16)

        verifier = self.hash_password(
            new_password,
            auth_salt
        )

        with self.connect() as conn:

            cursor = conn.execute("""
                UPDATE vault_metadata
                SET
                    auth_salt = ?,
                    password_verifier = ?,
                    master_key_salt = ?,
                    encrypted_vault_key = ?
                WHERE id = 1
            """, (
                auth_salt,
                verifier,
                master_key_salt,
                encrypted_vault_key
            ))

            if cursor.rowcount != 1:
                raise RuntimeError("Master password update failed.")

    # ADD CREDENTIAL

    def add_credential(self, website, username, password):

        with self.connect() as conn:

            cursor = conn.execute("""
                INSERT INTO credentials (
                    website,
                    username,
                    password,
                    created_at
                )
                VALUES (?, ?, ?, ?)
            """, (
                website,
                username,
                password,
                datetime.now().isoformat()
            ))

            return cursor.lastrowid

    # GET CREDENTIALS

    def get_credentials(self):

        with self.connect() as conn:

            return conn.execute("""
                SELECT
                    id,
                    website,
                    username,
                    password,
                    created_at
                FROM credentials
                ORDER BY id DESC
            """).fetchall()

    # DELETE CREDENTIAL

    def delete_credential(self, credential_id):

        with self.connect() as conn:

            cursor = conn.execute("""
                DELETE FROM credentials
                WHERE id = ?
            """, (credential_id,))

            return cursor.rowcount > 0

    # UPDATE CREDENTIAL

    def update_credential(
        self,
        credential_id,
        website,
        username,
        password
    ):

        with self.connect() as conn:

            cursor = conn.execute("""
                UPDATE credentials
                SET
                    website = ?,
                    username = ?,
                    password = ?
                WHERE id = ?
            """, (
                website,
                username,
                password,
                credential_id
            ))

            return cursor.rowcount > 0

    # SAVE RECOVERY INFORMATION

    def save_recovery_information(
        self,
        question,
        answer_salt,
        answer_hash,
        recovery_salt,
        encrypted_vault_key
    ):

        with self.connect() as conn:

            conn.execute("""
                INSERT INTO recovery_metadata (
                    id,
                    security_question,
                    answer_salt,
                    answer_hash,
                    recovery_salt,
                    encrypted_vault_key
                )
                VALUES (1, ?, ?, ?, ?, ?)

                ON CONFLICT(id) DO UPDATE SET
                    security_question = excluded.security_question,
                    answer_salt = excluded.answer_salt,
                    answer_hash = excluded.answer_hash,
                    recovery_salt = excluded.recovery_salt,
                    encrypted_vault_key = excluded.encrypted_vault_key
            """, (
                question,
                answer_salt,
                answer_hash,
                recovery_salt,
                encrypted_vault_key
            ))

    # GET RECOVERY INFORMATION

    def get_recovery_information(self):

        with self.connect() as conn:

            return conn.execute("""
                SELECT
                    security_question,
                    answer_salt,
                    answer_hash,
                    recovery_salt,
                    encrypted_vault_key
                FROM recovery_metadata
                WHERE id = 1
            """).fetchone()

    # VERIFY SECURITY ANSWER

    def verify_security_answer(self, answer):

        recovery = self.get_recovery_information()

        if recovery is None:
            return False

        _, salt, stored_hash, _, _ = recovery

        entered_hash = self.hash_password(
            answer.strip().casefold(),
            salt
        )

        return hmac.compare_digest(
            entered_hash,
            stored_hash
        )

    # VERIFY RECOVERY ANSWER AND GET RECOVERY KEY DATA

    def get_recovery_key_information(self, answer):

        recovery = self.get_recovery_information()

        if recovery is None:
            return None

        if not self.verify_security_answer(answer):
            return None

        return recovery[3], recovery[4]

    # DELETE VAULT DATA

    def delete_all_vault_data(self):

        with self.connect() as conn:

            conn.execute("DELETE FROM credentials")
            conn.execute("DELETE FROM recovery_metadata")
            conn.execute("DELETE FROM vault_metadata")
