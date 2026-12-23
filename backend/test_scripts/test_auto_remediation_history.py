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

# Update finding status
finding_id = 1

update_data = {
    "status": "In Progress"
}

update_response = requests.put(
    f"{BASE_URL}/findings/{finding_id}",
    json=update_data,
    headers=headers
)

print("Update Status Code:", update_response.status_code)
print("Update Response:", update_response.json())

# Retrieve remediation history
history_response = requests.get(
    f"{BASE_URL}/findings/{finding_id}/actions",
    headers=headers
)

print("\nHistory Status Code:", history_response.status_code)
print("History Response:", history_response.json())