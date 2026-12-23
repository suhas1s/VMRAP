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

    # Retrieve vulnerabilities
    response = requests.get(
        f"{base_url}/api/vulnerabilities",
        headers=headers
    )

    print("Status Code:", response.status_code)
    print("Response:", response.json())

else:
    print("Login failed!")