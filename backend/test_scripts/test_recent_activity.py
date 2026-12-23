import requests

BASE_URL = "http://127.0.0.1:5000"

# Login
login_response = requests.post(
    f"{BASE_URL}/api/login",
    json={
        "username": "admin",
        "password": "Admin@123"
    }
)

token = login_response.json()["access_token"]

# Fetch recent activity
response = requests.get(
    f"{BASE_URL}/api/recent-activity",
    headers={
        "Authorization": f"Bearer {token}"
    }
)

print("Status Code:", response.status_code)
print("Response:")
print(response.json())