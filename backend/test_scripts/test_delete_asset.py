import requests

base_url = "http://127.0.0.1:5000"

# Admin login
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

    # Asset ID to delete
    asset_id = 1

    # Send DELETE request
    response = requests.delete(
        f"{base_url}/api/assets/{asset_id}",
        headers=headers
    )

    print("Status Code:", response.status_code)
    print("Response:", response.json())

else:
    print("Login failed!")