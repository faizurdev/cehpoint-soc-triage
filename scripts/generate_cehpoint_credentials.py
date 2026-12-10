"""Generate environment values for CEHpoint analyst authentication."""
import getpass
import hashlib
import secrets

iterations = 310_000
username = input("Analyst username: ").strip()
if not username:
    raise SystemExit("Username cannot be empty.")

password = getpass.getpass("Analyst password (minimum 14 characters): ")
confirm = getpass.getpass("Confirm password: ")
if password != confirm:
    raise SystemExit("Passwords do not match.")
if len(password) < 14:
    raise SystemExit("Use a password with at least 14 characters.")

salt = secrets.token_bytes(16)
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
session_secret = secrets.token_urlsafe(48)

print("\\nAdd these values to the cehpoint service environment in compose.yaml:")
print(f"SOC_USERNAME: {username}")
print(f"SOC_PASSWORD_SALT: {salt.hex()}")
print(f"SOC_PASSWORD_HASH: {digest.hex()}")
print(f"SOC_SESSION_SECRET: {session_secret}")
print("\\nKeep these values private. Do not commit them to source control.")
