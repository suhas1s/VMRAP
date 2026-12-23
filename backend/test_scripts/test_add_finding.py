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

    # Finding details
    finding_data = {
        "asset_id": 1,
        "vulnerability_id": 1,
        "status": "Open",
        "assignee": "Security Team",
        "notes": "Apache Log4j vulnerability identified in Web Server.",
        "due_date": "2026-12-30"
    }

    # Add finding
    response = requests.post(
        f"{base_url}/api/findings",
        json=finding_data,
        headers=headers
    )

    print("Status Code:", response.status_code)
    print("Response:", response.json())

else:
    print("Login failed!")