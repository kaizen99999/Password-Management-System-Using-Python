from password_generator import PasswordGenerator

generator = PasswordGenerator()

password = generator.generate_password(16)

print("Generated Password:", password)
print("Password Length:", len(password))