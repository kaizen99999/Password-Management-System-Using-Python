import secrets
import string


class PasswordGenerator:

    def generate_password(
        self,
        length=16,
        use_uppercase=True,
        use_lowercase=True,
        use_digits=True,
        use_symbols=True
    ):

        characters = ""

        if use_uppercase:
            characters += string.ascii_uppercase

        if use_lowercase:
            characters += string.ascii_lowercase

        if use_digits:
            characters += string.digits

        if use_symbols:
            characters += "!@#$%^&*()-_=+"

        if not characters:
            raise ValueError("Select at least one character type.")

        if length < 8 or length > 128:
            raise ValueError("Password length must be between 8 and 128.")

        password = []

        # Guarantee at least one character from each selected category
        categories = []

        if use_uppercase:
            categories.append(string.ascii_uppercase)

        if use_lowercase:
            categories.append(string.ascii_lowercase)

        if use_digits:
            categories.append(string.digits)

        if use_symbols:
            categories.append("!@#$%^&*()-_=+")

        if length < len(categories):
            raise ValueError("Password length is too short.")

        for category in categories:
            password.append(secrets.choice(category))

        # Fill remaining positions
        for _ in range(length - len(password)):
            password.append(secrets.choice(characters))

        # Securely shuffle characters
        secrets.SystemRandom().shuffle(password)

        return "".join(password)