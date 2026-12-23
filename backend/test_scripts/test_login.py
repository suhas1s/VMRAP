import requests

# Login API URL
url = "http://127.0.0.1:5000/api/login"

# Admin login credentials
data = {
    "username": "admin",
    "password": "wrongpassword"  # Intentionally incorrect password for testing
}

# Send POST request
response = requests.post(url, json=data)

# Display response
print("Status Code:", response.status_code)

print("Response:")

print(response.json())