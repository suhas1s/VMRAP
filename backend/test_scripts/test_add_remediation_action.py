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

# Remediation action details
action_data = {
    "action_type": "Patch Applied",
    "description": "Applied the security patch to fix the Apache Log4j vulnerability.",
    "performed_by": "Security Team"
}

# Add remediation action
finding_id = 1

response = requests.post(
    f"{BASE_URL}/findings/{finding_id}/actions",
    json=action_data,
    headers=headers
)

print("Status Code:", response.status_code)
print("Response:", response.json())