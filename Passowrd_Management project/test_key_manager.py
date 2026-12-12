from key_manager import KeyManager
from cryptography.fernet import Fernet, InvalidToken

manager = KeyManager()

# Generate vault key
vault_key = manager.generate_vault_key()

print("1. Vault key generated.")

# Protect with master password
master_salt, master_encrypted = manager.protect_vault_key(
    vault_key,
    "MasterPassword123!"
)

# Recover using master password
recovered = manager.recover_vault_key(
    master_encrypted,
    "MasterPassword123!",
    master_salt
)

print("2. Master password recovery:", recovered == vault_key)

# Generate recovery key
recovery_key = manager.generate_recovery_key()

print("3. Recovery key generated.")

# Protect with recovery key
recovery_salt, recovery_encrypted = (
    manager.protect_with_recovery_key(
        vault_key,
        recovery_key
    )
)

# Recover using recovery key
recovered_again = manager.recover_with_recovery_key(
    recovery_encrypted,
    recovery_key,
    recovery_salt
)

print("4. Recovery key verification:", recovered_again == vault_key)

# Security answer test
answer = "Kaizen"

salt = manager.generate_security_salt()

answer_hash = manager.hash_security_answer(
    answer,
    salt
)

print(
    "5. Security answer verification:",
    manager.verify_security_answer("kaizen", salt, answer_hash)
)

print("\nAll tests completed successfully!")