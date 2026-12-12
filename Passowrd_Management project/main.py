import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

from cryptography.fernet import InvalidToken

from database import DatabaseManager
from vault_manager import VaultManager
from key_manager import KeyManager
from password_generator import PasswordGenerator


class SecureVaultApp:

    def __init__(self, root):

        self.root = root
        self.root.title("SecureVault - Password Manager")
        self.root.geometry("850x550")
        self.root.configure(bg="#172033")

        self.db = DatabaseManager()
        self.key_manager = KeyManager()
        self.vault = None

        self.show_login()

    def clear_window(self):

        for widget in self.root.winfo_children():
            widget.destroy()

    # ---------------- LOGIN ----------------

    def show_login(self):

        self.clear_window()

        frame = tk.Frame(
            self.root,
            bg="#263449",
            padx=40,
            pady=35
        )

        frame.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(
            frame,
            text="SECUREVAULT",
            font=("Arial", 24, "bold"),
            fg="white",
            bg="#263449"
        ).pack(pady=15)

        if self.db.get_vault_metadata() is None:

            tk.Label(
                frame,
                text="Create Master Password",
                fg="white",
                bg="#263449"
            ).pack()

            self.password_entry = tk.Entry(
                frame,
                show="*",
                width=30
            )

            self.password_entry.pack(pady=10)

            tk.Label(
                frame,
                text="Confirm Master Password",
                fg="white",
                bg="#263449"
            ).pack()

            self.confirm_entry = tk.Entry(
                frame,
                show="*",
                width=30
            )

            self.confirm_entry.pack(pady=10)

            tk.Button(
                frame,
                text="Create Vault",
                command=self.create_vault,
                width=20
            ).pack(pady=15)

        else:

            tk.Label(
                frame,
                text="Enter Master Password",
                fg="white",
                bg="#263449"
            ).pack()

            self.password_entry = tk.Entry(
                frame,
                show="*",
                width=30
            )

            self.password_entry.pack(pady=15)

            tk.Button(
                frame,
                text="Unlock Vault",
                command=self.login,
                width=20
            ).pack(pady=10)

            tk.Button(
                frame,
                text="Forgot Master Password?",
                command=self.recover_password,
                width=25
            ).pack(pady=5)

    # ---------------- CREATE VAULT ----------------

    def create_vault(self):

        password = self.password_entry.get()
        confirm = self.confirm_entry.get()

        if len(password) < 12:

            messagebox.showerror(
                "Error",
                "Master password must contain at least 12 characters."
            )
            return

        if password != confirm:

            messagebox.showerror(
                "Error",
                "Passwords do not match."
            )
            return

        question = simpledialog.askstring(
            "Security Question",
            "Enter a security question:",
            parent=self.root
        )

        if not question or not question.strip():
            messagebox.showerror(
                "Error",
                "Security question is required."
            )
            return

        answer = simpledialog.askstring(
            "Security Answer",
            "Enter your security answer:",
            show="*",
            parent=self.root
        )

        if not answer or not answer.strip():
            messagebox.showerror(
                "Error",
                "Security answer is required."
            )
            return

        try:

            # Generate random vault encryption key

            vault_key = self.key_manager.generate_vault_key()

            # Protect vault key using master password

            master_salt, encrypted_master_key = (
                self.key_manager.protect_vault_key(
                    vault_key,
                    password
                )
            )

            # Generate recovery key

            recovery_key = (
                self.key_manager.generate_recovery_key()
            )

            # Protect vault key using recovery key

            recovery_salt, encrypted_recovery_key = (
                self.key_manager.protect_with_recovery_key(
                    vault_key,
                    recovery_key
                )
            )

            # Hash security answer

            answer_salt = (
                self.key_manager.generate_security_salt()
            )

            answer_hash = (
                self.key_manager.hash_security_answer(
                    answer,
                    answer_salt
                )
            )

            # Save vault information

            self.db.create_vault(
                password,
                master_salt,
                encrypted_master_key
            )

            # Save recovery information

            self.db.save_recovery_information(
                question.strip(),
                answer_salt,
                answer_hash,
                recovery_salt,
                encrypted_recovery_key
            )

            # Display recovery key once

            self.show_recovery_key(recovery_key)

        except Exception as error:

            messagebox.showerror(
                "Vault Creation Error",
                str(error)
            )

    # ---------------- DISPLAY RECOVERY KEY ----------------

    def show_recovery_key(self, recovery_key):

        window = tk.Toplevel(self.root)

        window.title("Your Recovery Key")
        window.geometry("500x280")
        window.configure(bg="#263449")

        window.transient(self.root)
        window.grab_set()

        tk.Label(
            window,
            text="SAVE YOUR RECOVERY KEY",
            font=("Arial", 17, "bold"),
            fg="white",
            bg="#263449"
        ).pack(pady=15)

        tk.Label(
            window,
            text=(
                "Store this key somewhere safe and offline.\n"
                "It will not be displayed again."
            ),
            fg="white",
            bg="#263449"
        ).pack(pady=10)

        key_entry = tk.Entry(
            window,
            width=48,
            justify="center"
        )

        key_entry.pack(pady=10)

        key_entry.insert(0, recovery_key)
        key_entry.configure(state="readonly")

        def copy_key():

            self.root.clipboard_clear()
            self.root.clipboard_append(recovery_key)

            messagebox.showinfo(
                "Copied",
                "Recovery key copied to clipboard.",
                parent=window
            )

        tk.Button(
            window,
            text="Copy Recovery Key",
            command=copy_key
        ).pack(pady=5)

        def finish():

            confirmed = messagebox.askyesno(
                "Confirm",
                "Have you safely saved your recovery key?",
                parent=window
            )

            if confirmed:

                window.destroy()

                messagebox.showinfo(
                    "Success",
                    "Your SecureVault has been created."
                )

                self.show_login()

        tk.Button(
            window,
            text="I Have Saved My Key",
            command=finish
        ).pack(pady=15)

    # ---------------- LOGIN ----------------

    def login(self):

        password = self.password_entry.get()

        try:

            if self.db.verify_master_password(password):

                self.vault = VaultManager(
                    password,
                    self.db
                )

                self.show_dashboard()

            else:

                messagebox.showerror(
                    "Access Denied",
                    "Incorrect master password."
                )

        except Exception as error:

            messagebox.showerror(
                "Login Error",
                str(error)
            )

    # ---------------- PASSWORD RECOVERY ----------------

    def recover_password(self):

        recovery_info = self.db.get_recovery_information()

        if recovery_info is None:

            messagebox.showerror(
                "Recovery Error",
                "Recovery information is unavailable."
            )
            return

        question = recovery_info[0]

        answer = simpledialog.askstring(
            "Security Verification",
            question,
            parent=self.root
        )

        if not answer:
            return

        recovery_key = simpledialog.askstring(
            "Recovery Key",
            "Enter your recovery key:",
            parent=self.root
        )

        if not recovery_key:
            return

        if not self.db.verify_security_answer(answer):

            messagebox.showerror(
                "Recovery Failed",
                "Incorrect security answer."
            )
            return

        recovery_data = (
            self.db.get_recovery_key_information(answer)
        )

        if recovery_data is None:
            messagebox.showerror(
                "Recovery Failed",
                "Recovery verification failed."
            )
            return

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

            messagebox.showerror(
                "Recovery Failed",
                "Invalid recovery key."
            )
            return

        new_password = simpledialog.askstring(
            "New Master Password",
            "Enter your new master password:",
            show="*",
            parent=self.root
        )

        if not new_password:
            return

        if len(new_password) < 12:

            messagebox.showerror(
                "Error",
                "Password must contain at least 12 characters."
            )
            return

        confirm = simpledialog.askstring(
            "Confirm Password",
            "Confirm your new master password:",
            show="*",
            parent=self.root
        )

        if new_password != confirm:

            messagebox.showerror(
                "Error",
                "Passwords do not match."
            )
            return

        try:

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

            messagebox.showinfo(
                "Success",
                "Master password reset successfully."
            )

            self.show_login()

        except Exception as error:

            messagebox.showerror(
                "Recovery Error",
                str(error)
            )

    # ---------------- DASHBOARD ----------------

    def show_dashboard(self):

        self.clear_window()

        header = tk.Frame(
            self.root,
            bg="#263449",
            height=70
        )

        header.pack(fill="x")

        tk.Label(
            header,
            text="SECUREVAULT",
            font=("Arial", 20, "bold"),
            fg="white",
            bg="#263449"
        ).pack(side="left", padx=20, pady=15)

        tk.Button(
            header,
            text="Lock Vault",
            command=self.show_login
        ).pack(side="right", padx=20)

        content = tk.Frame(
            self.root,
            bg="#172033",
            padx=25,
            pady=20
        )

        content.pack(fill="both", expand=True)

        tk.Label(
            content,
            text="Password Vault",
            font=("Arial", 20, "bold"),
            fg="white",
            bg="#172033"
        ).pack(anchor="w", pady=10)

        buttons = tk.Frame(content, bg="#172033")
        buttons.pack(fill="x", pady=10)

        actions = [
            ("Add Credential", self.add_credential),
            ("View Password", self.view_password),
            ("Delete Credential", self.delete_credential),
            ("Generate Password", self.generate_password)
        ]

        for title, action in actions:

            tk.Button(
                buttons,
                text=title,
                command=action,
                padx=10,
                pady=8
            ).pack(side="left", padx=5)

        search_frame = tk.Frame(content, bg="#172033")
        search_frame.pack(fill="x", pady=15)

        self.search_entry = tk.Entry(
            search_frame,
            width=35
        )

        self.search_entry.pack(side="left", padx=5)

        tk.Button(
            search_frame,
            text="Search",
            command=self.search_credentials
        ).pack(side="left")

        tk.Button(
            search_frame,
            text="Show All",
            command=self.refresh_credentials
        ).pack(side="left", padx=5)

        columns = ("ID", "Website", "Username", "Created")

        self.table = ttk.Treeview(
            content,
            columns=columns,
            show="headings",
            height=12
        )

        for column in columns:

            self.table.heading(
                column,
                text=column
            )

            self.table.column(
                column,
                width=150
            )

        self.table.pack(
            fill="both",
            expand=True
        )

        self.refresh_credentials()

    # ---------------- CREDENTIALS ----------------

    def refresh_credentials(self):

        self.load_credentials(
            self.vault.view_credentials()
        )

    def load_credentials(self, records):

        for item in self.table.get_children():
            self.table.delete(item)

        for record in records:

            self.table.insert(
                "",
                "end",
                values=(
                    record["id"],
                    record["website"],
                    record["username"],
                    record["created_at"]
                )
            )

    def add_credential(self):

        website = simpledialog.askstring(
            "Website",
            "Enter website/application:"
        )

        if not website:
            return

        username = simpledialog.askstring(
            "Username",
            "Enter username:"
        )

        if not username:
            return

        password = simpledialog.askstring(
            "Password",
            "Enter password:",
            show="*"
        )

        if not password:
            return

        try:

            self.vault.add_credential(
                website,
                username,
                password
            )

            messagebox.showinfo(
                "Success",
                "Credential saved securely!"
            )

            self.refresh_credentials()

        except Exception as error:

            messagebox.showerror(
                "Error",
                str(error)
            )

    def view_password(self):

        selected = self.table.selection()

        if not selected:

            messagebox.showwarning(
                "Warning",
                "Select an account first."
            )

            return

        credential_id = int(
            self.table.item(
                selected[0],
                "values"
            )[0]
        )

        for record in self.vault.view_credentials():

            if record["id"] == credential_id:

                messagebox.showinfo(
                    "Credential Details",
                    f"Website: {record['website']}\n"
                    f"Username: {record['username']}\n"
                    f"Password: {record['password']}"
                )

                return

    def delete_credential(self):

        selected = self.table.selection()

        if not selected:

            messagebox.showwarning(
                "Warning",
                "Select an account first."
            )

            return

        credential_id = int(
            self.table.item(
                selected[0],
                "values"
            )[0]
        )

        confirm = messagebox.askyesno(
            "Confirm",
            "Delete this credential?"
        )

        if confirm:

            if self.vault.delete_credential(credential_id):

                messagebox.showinfo(
                    "Success",
                    "Credential deleted."
                )

            self.refresh_credentials()

    def search_credentials(self):

        keyword = self.search_entry.get().strip()

        results = self.vault.search_credentials(
            keyword
        )

        self.load_credentials(results)

    # ---------------- PASSWORD GENERATOR ----------------

    def generate_password(self):

        length = simpledialog.askinteger(
            "Password Generator",
            "Enter password length (8-128):",
            minvalue=8,
            maxvalue=128
        )

        if length is None:
            return

        try:

            generator = PasswordGenerator()

            password = generator.generate_password(
                length
            )

            messagebox.showinfo(
                "Generated Password",
                password
            )

        except ValueError as error:

            messagebox.showerror(
                "Error",
                str(error)
            )


if __name__ == "__main__":

    root = tk.Tk()

    app = SecureVaultApp(root)

    root.mainloop()
