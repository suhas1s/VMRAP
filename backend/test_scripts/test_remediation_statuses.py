import requests

BASE_URL = "http://127.0.0.1:5000/api"

# Login to get JWT token
login_data = {
    "username": "admin",
    "password": "Admin@123"
}

login_response = requests.post(
    f"{BASE_URL}/login",
    json=login_data
)

token = login_response.json()["access_token"]

# Set authorization header
headers = {
    "Authorization": f"Bearer {token}"
}

# Get remediation statuses
response = requests.get(
    f"{BASE_URL}/remediation-statuses",
    headers=headers
)

print("Status Code:", response.status_code)
print("Response:", response.json())