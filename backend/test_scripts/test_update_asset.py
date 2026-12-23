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

    # Asset ID to update
    asset_id = 1

    # Updated information
    updated_data = {
        "name": "Updated Web Server",
        "ip_address": "192.168.1.20",
        "criticality": "Critical"
    }

    # Send PUT request
    response = requests.put(
        f"{base_url}/api/assets/{asset_id}",
        json=updated_data,
        headers=headers
    )

    print("Status Code:", response.status_code)
    print("Response:", response.json())

else:
    print("Login failed!")