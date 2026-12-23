import requests

base_url = "http://127.0.0.1:5000"

# Admin login credentials
login_data = {
    "username": "admin",
    "password": "Admin@123"
}

# Login
login_response = requests.post(
    f"{base_url}/api/login",
    json=login_data
)

if login_response.status_code == 200:

    # Get JWT token
    token = login_response.json()["access_token"]

    headers = {
        "Authorization": f"Bearer {token}"
    }

    # Asset information
    asset_data = {
        "name": "Web Server",
        "asset_type": "Server",
        "ip_address": "192.168.1.10",
        "environment": "Production",
        "criticality": "High",
        "owner": "IT Department"
    }

    # Add asset
    response = requests.post(
        f"{base_url}/api/assets",
        json=asset_data,
        headers=headers
    )

    print("Status Code:", response.status_code)
    print("Response:", response.json())

else:

    print("Login failed!")