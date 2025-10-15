# 4ttth Webshell

This repository contains a webshell developed by the AWSLC - HAU team for educational and research purposes. The webshell provides a simple interface to interact with the server and execute commands remotely.
This was created solely for 6OSAPP course for Holy Angel University students that couldn't access or start their own VMs, this is solely intended for VMs deployed in the cloud (mainly Linux machines).

## Features
- Execute shell commands on the server
- Upload and download files via git
- Basic authentication for access control
- Command restrictions for registered users such as `shutdown`, `reboot`, etc.
- No containerization, baremetal only, (solely for learning use)
- The webshell will be based off of the virtual machine deployed since there will be no containerization.

## Prerequisites
- Python
- Pip
- Nginx (optional)


## Installation
1. Clone the repository to your web server's document root:
   ```bash
   git clone
    ```
2. Navigate to the project directory:
    ```
    bash
    cd hau-webshell
    ```
3.  Activate the virtual environment:
    ```
    source
    ./venv/bin/activate
    ```
4.  Create a new `.env` file under the root directory:
    ```
    WEBSHELL_SECRET
    WEBSHELL_SMTP_HOST
    WEBSHELL_SMTP_PORT
    WEBSHELL_SMTP_USER
    WEBSHELL_SMTP_PASS
    WEBSHELL_FROM
    ALLOWED_EMAIL_DOMAIN
    DB_PATH
    ```
5. Run via Python to install requirements via pip:
    ```
    pip install flask flask-socketio eventlet bcrypt
    ```
6. Once done installing, run the `app.py` by:
    ```
    python3 app.py
    ```
7. You should see your own terminal running on `127.0.0.1:5000`.

Made with <3 4ttth