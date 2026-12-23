import requests

base_url = "http://127.0.0.1:5000"

# Login
login_data = {
    "username": "admin",
    "password": "Admin@123"
}

login_response = requests.post(
    f"{base_url}/api/login",
    json=login_data
)

if login_response.status_code == 200:

    token = login_response.json()["access_token"]

    headers = {
        "Authorization": f"Bearer {token}"
    }

    # Updated finding details
    updated_data = {
        "status": "In Progress",
        "assignee": "IT Security Team",
        "notes": "Remediation is currently in progress.",
        "due_date": "2027-01-05"
    }

    # Update finding with ID 1
    response = requests.put(
        f"{base_url}/api/findings/1",
        json=updated_data,
        headers=headers
    )

    print("Status Code:", response.status_code)
    print("Response:", response.json())

else:
    print("Login failed!")