from encryption import EncryptionManager

manager = EncryptionManager("MyTestMasterPassword123!")

original = "example_password_987"

encrypted = manager.encrypt_data(original)

decrypted = manager.decrypt_data(encrypted)

print("Original:", original)
print("Encrypted:", encrypted.decode())
print("Decrypted:", decrypted)

assert original == decrypted

print("\nEncryption test successful!")