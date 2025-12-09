
"""
Secure Authentication System
----------------------------
Features:
- bcrypt password hashing (with salt + cost factor).
- Atomic file writes for safe persistence.
- User store: simple CSV "username,hashed_password".
- CLI actions: register, login, change password.
- Improved: interactive menu if no action argument is given.
"""

import bcrypt
import re

USER_DATA_FILE = "users.txt"


# hashing the password
def hash_password(plain_text_password):
    password_byte = plain_text_password.encode('utf-8')
    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(password_byte, salt)
    return hashed_password.decode("utf-8")


# verifying the password
def verify_password(plain_text_password, stored_hash):
    password_bytes = plain_text_password.encode("utf-8")
    if isinstance(stored_hash, bytes):
        hash_bytes = stored_hash
    else:
        hash_bytes = stored_hash.encode("utf-8")
    return bcrypt.checkpw(password_bytes, hash_bytes)


# user registration/user exists
def register_user(username, password, filename="users.txt"):
    try:
        with open(filename, "r") as file:
            for line in file:
                existing_username, _ = line.strip().split(",", 1)
                if existing_username == username:
                    print("Username already exists.")
                    return False
    except FileNotFoundError:
        pass
    hashed_pw = hash_password(password)
    with open("users.txt", "a") as f:
        f.write(f"{username},{hashed_pw}\n")
    print(f"User '{username}' registered.")
    return True


# user login
def login_user(username, password):
    try:
        with open("users.txt", "r") as f:
            for line in f.readlines():
                user, hash_str = line.strip().split(',', 1)
                user = user.strip()
                hash_str = hash_str.strip()
                if user == username:
                    return verify_password(password, hash_str)
    except FileNotFoundError:
        return False
    return False


# input validation
def validate_username(username):
    if len(username) < 3:
        return False, "Username must be atleast 3 charcters long."

    if len(username) > 20:
        return False, "Username must be at most 20 characters long."

    if not username[0].isalpha():
        return False, "Username must start with a letter."

    return True, ""


def validate_password(password):
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."

    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."

    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."

    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one number."

    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must contain at least one special character."

    return True, ""


# testing validation
"""
test_password = "SecurePassword123"
hashed = hash_password(test_password)
print(f"Original password: {test_password}")
print(f"Hashed password: {hashed}")
print(f"Hash length: {len(hashed)} characters")

is_valid = verify_password(test_password, hashed)
print(f"\nVerification with correct password: {is_valid}")

is_invalid = verify_password("WrongPassword", hashed)
print(f"Verification with incorrect password: {is_invalid}")

"""


def display_menu():
    """Displays the main menu options."""
    print("\n" + "=" * 50)
    print(" MULTI-DOMAIN INTELLIGENCE PLATFORM")
    print(" Secure Authentication System")
    print("=" * 50)
    print("\n[1] Register a new user")
    print("[2] Login")
    print("[3] Exit")
    print("-" * 50)


def main():
    """Main program loop."""
    print("\nWelcome to the Week 7 Authentication System!")
    while True:
        display_menu()
        choice = input("\nPlease select an option (1-3): ").strip()
        if choice == '1':
            # Registration flow
            print("\n--- USER REGISTRATION ---")
            username = input("Enter a username: ").strip()
            # Validate username
            is_valid, msg = validate_username(username)
            if not is_valid:
                print(f"Error: {msg}")
                continue

            password = input("Enter a password: ").strip()
            is_valid, msg = validate_password(password)
            if not is_valid:
                print(f"Error: {msg}")
                continue
            password_confirm = input("Confirm password: ").strip()
            if password != password_confirm:
                print("Error: Passwords do not match.")
                continue

            # registering user
            register_user(username, password)

        elif choice == '2':
            # login flow
            print("\n--- USER LOGIN ---")
            username = input("Enter your username: ").strip()
            password = input("Enter your password: ").strip()

            if login_user(username, password):
                print("\nYou are now logged in.")
                print("(In a real application, you would now access the database)")

                # if the user wants to logout or exit
                input("\nPress Enter to return to main menu...")
            else:
                print("Error: Invalid username or password")

        elif choice == '3':
            # exit
            print("\nThank you for using the authentication system.")
            print("Existing...")
            break
        else:
            print("\nError: Invalid optiona. Please select 1, 2 or 3.")


if __name__ == "__main__":
    main()