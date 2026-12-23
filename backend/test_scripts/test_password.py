from getpass import getpass
from werkzeug.security import generate_password_hash, check_password_hash

password = getpass("Enter a test password: ")

hashed_password = generate_password_hash(password)

print("Password hash generated successfully.")

# Verify correct password
result = check_password_hash(hashed_password, password)
print("Correct Password Check:", result)

# Verify incorrect password
wrong_result = check_password_hash(hashed_password, "WrongTestPassword123!")
print("Wrong Password Check:", wrong_result)