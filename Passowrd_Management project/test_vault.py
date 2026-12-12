from database import DatabaseManager
from vault_manager import VaultManager

db = DatabaseManager()

if db.get_vault_metadata() is None:
    db.create_vault("TestMasterPassword123!")

vault = VaultManager("TestMasterPassword123!", db)

# Add credential
vault.add_credential(
    "github.com",
    "testuser",
    "TestPassword@123"
)

print("\nCredentials:")

# Display credentials
for item in vault.view_credentials():
    print(item)

print("\nSearch Results:")

for item in vault.search_credentials("github"):
    print(item["website"])