import requests

BASE_URL = "http://127.0.0.1:5000/api"

# Login
login_data = {
    "username": "admin",
    "password": "Admin@123"
}

login_response = requests.post(
    f"{BASE_URL}/login",
    json=login_data
)

token = login_response.json()["access_token"]

headers = {
    "Authorization": f"Bearer {token}"
}

# Get dashboard summary
response = requests.get(
    f"{BASE_URL}/dashboard/summary",
    headers=headers
)

print("Status Code:", response.status_code)
print("Dashboard Summary:")

print(response.json())