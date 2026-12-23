# VMRAP – Vulnerability Management and Risk Assessment Platform

VMRAP is a web-based application for managing results from authorised vulnerability assessments. It helps teams maintain asset and vulnerability records, assess risk, prioritize findings and track remediation.

## Features

- User authentication.
- Asset registration and management
- Vulnerability records with CVE, CWE and CVSS details
- Finding management and asset-vulnerability mapping
- Risk scoring based on CVSS score and asset criticality
- Remediation assignment, status tracking and activity history
- Dashboard for viewing assets, findings, risk and remediation progress
- User profile and account activity

## Technology Stack

- **Frontend:** React, Vite, JavaScript and CSS
- **Backend:** Python and Flask (REST API)
- **Database:** SQLite with Flask-SQLAlchemy
- **Authentication:** JWT

## Scope and Limitations

VMRAP manages assessment information entered by users. It does not currently perform automated asset discovery or vulnerability scanning, retrieve CVE/CWE data from external feeds, deploy patches, or verify fixes through rescanning. MFA, SSO and external ticketing integrations are also not included.

## How to Run Locally

Follow these steps to run the VMRAP application on your local machine.

### Prerequisites

Install the following:

- Python 3.12 or later
- Node.js and npm
- Git

### 1. Clone the Repository

```cmd
git clone https://github.com/suhas1s/VMRAP.git
cd VMRAP
```

### 2. Set Up the Backend

Open CMD in the project root directory.

```cmd
cd backend
```

Create a Python virtual environment:

```cmd
python -m venv .venv
```

Activate the virtual environment:

```cmd
.venv\Scripts\activate
```

Install the required dependencies:

```cmd
pip install -r requirements.txt
```

Create the environment configuration file:

```cmd
copy .env.example .env
```

Update the `.env` file with appropriate configuration values.

### 3. Create an Admin Account

Run the admin creation script:

```cmd
python test_scripts/create_admin.py
```

Follow the prompts to enter the administrator username and password.

### 4. Start the Backend Server

```cmd
python app.py
```

The Flask backend will run at:

`http://127.0.0.1:5000`

Keep this terminal running.

### 5. Set Up the Frontend

Open a **new CMD window** and navigate to the project directory:

```cmd
cd "VMRAP\frontend"
```

Install frontend dependencies:

```cmd
npm install
```

Create the frontend environment configuration:

```cmd
copy .env.example .env
```

### 6. Start the Frontend Server

```cmd
npm run dev
```

The React frontend will be available at:

`http://localhost:5173`

### 7. Access VMRAP

Open your browser and visit:

`http://localhost:5173`

Log in using the administrator credentials created earlier.


## Repository Contents

The repository contains the React frontend and Flask backend source code. Local virtual environments, `node_modules`, secret files and databases containing real or sensitive information should not be committed.
