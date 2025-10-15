import select
import eventlet
eventlet.monkey_patch()

import os, re, sqlite3, time, secrets, smtplib, threading, pty, os, select, errno
from flask import Flask, request, session, redirect, url_for, render_template_string, jsonify, send_from_directory
from flask_socketio import SocketIO, emit, join_room, leave_room
import bcrypt
from datetime import datetime, timedelta
import pathlib

# ---------- CONFIG ----------
APP_SECRET = os.environ.get("WEBSHELL_SECRET") or "please-change-me-to-a-random-string"
SMTP_HOST = os.environ.get("WEBSHELL_SMTP_HOST") or "smtp.example.com"
SMTP_PORT = int(os.environ.get("WEBSHELL_SMTP_PORT") or 587)
SMTP_USER = os.environ.get("WEBSHELL_SMTP_USER") or "relay@folded.cloud"
SMTP_PASS = os.environ.get("WEBSHELL_SMTP_PASS") or "smtp-pass"
FROM_ADDR = os.environ.get("WEBSHELL_FROM") or "no-reply@folded.cloud"
ALLOWED_EMAIL_DOMAIN = os.environ.get("ALLOWED_EMAIL_DOMAIN") or "folded.cloud"
DB_PATH = os.environ.get("DB_PATH") or "/var/www/4ttth-webshell/webshell.db"
# OTP expires in seconds
OTP_EXPIRY = 10 * 60
# ----------------------------

app = Flask(__name__)
app.secret_key = APP_SECRET
socketio = SocketIO(app, cors_allowed_origins="*",async_mode='eventlet',ping_interval=25,ping_timeout=60)  # in prod set to your domain and use TLS

# ensure DB exists
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
conn = sqlite3.connect(DB_PATH, check_same_thread=False)
cur = conn.cursor()
cur.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE,
    password_hash BLOB,
    username TEXT UNIQUE,
    confirmed INTEGER DEFAULT 0,
    created_at INTEGER
)
""")
cur.execute("""
CREATE TABLE IF NOT EXISTS otps (
    email TEXT,
    otp TEXT,
    expires_at INTEGER
)
""")
conn.commit()

# ---------------- util ----------------
# ---------------- util ----------------
def send_email(to_addr, subject, body, is_html=False):
    # Basic SMTP client
    s = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10)
    s.starttls()
    s.login(SMTP_USER, SMTP_PASS)
    content_type = "text/html; charset=utf-8" if is_html else "text/plain; charset=utf-8"
    msg = f"From: {FROM_ADDR}\r\nTo: {to_addr}\r\nSubject: {subject}\r\nContent-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n{body}"
    s.sendmail(FROM_ADDR, [to_addr], msg)
    s.quit()

def sanitize_username(email):
    local = email.split("@",1)[0]
    sanitized = re.sub(r'[^a-z0-9_-]', '_', local.lower())
    return sanitized[:28]

def create_system_user(username):
    """Create system user if not exists, lock password (so they can't SSH)"""
    try:
        import pwd
        pwd.getpwnam(username)
        return True
    except KeyError:
        pass
    cmd = ["sudo", "/usr/sbin/useradd", "-m", "-s", "/bin/bash", username]
    r = os.system(" ".join(cmd))
    if r != 0:
        return False
    random_pass = secrets.token_urlsafe(12)
    chpasswd_cmd = f"echo {username}:{random_pass} | sudo /usr/sbin/chpasswd"
    os.system(chpasswd_cmd)
    os.system(f"sudo /usr/sbin/usermod -L {username}")
    return True

def store_user(email, password_plain):
    username = sanitize_username(email)
    ph = bcrypt.hashpw(password_plain.encode(), bcrypt.gensalt())
    ts = int(time.time())
    try:
        cur.execute("INSERT INTO users (email,password_hash,username,created_at) VALUES (?,?,?,?)",
                    (email, ph, username, ts))
        conn.commit()
    except sqlite3.IntegrityError:
        return False, "user exists"
    return True, username

def check_password(email, password_plain):
    cur.execute("SELECT password_hash FROM users WHERE email=? AND confirmed=1", (email,))
    r = cur.fetchone()
    if not r: return False
    ph = r[0]
    return bcrypt.checkpw(password_plain.encode(), ph)
@app.route('/static/<path:filename>')
def serve_static(filename):
    return send_from_directory(str(pathlib.Path(__file__).parent), filename)

@app.route("/")
def index():
    if session.get("email"):
        return redirect("/terminal")
    return render_template_string(INDEX_HTML)

@app.route("/register", methods=["POST"])
def register():
    data = request.form
    email = data.get("email","").strip().lower()
    password = data.get("password","")
    if not email.endswith("@" + ALLOWED_EMAIL_DOMAIN):
        return jsonify({"ok": False, "error":"email must end with "+ALLOWED_EMAIL_DOMAIN}), 400
    if not password or len(password) < 6:
        return jsonify({"ok":False, "error":"password too short"}), 400

    ok, username_or_err = store_user(email, password)
    if not ok:
        return jsonify({"ok":False,"error":username_or_err}), 400

    otp = "{:06d}".format(secrets.randbelow(1000000))
    expires = int(time.time()) + OTP_EXPIRY
    cur.execute("INSERT INTO otps (email, otp, expires_at) VALUES (?,?,?)", (email, otp, expires))
    conn.commit()
    html_email = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <style>
            body {{
                font-family: Arial, sans-serif;
                line-height: 1.6;
                margin: 0;
                padding: 0;
                background-color: #f8f9fa;
            }}
            .container {{
                max-width: 600px;
                margin: 20px auto;
                padding: 20px;
                background: white;
                border-radius: 10px;
                box-shadow: 0 0 20px rgba(0,0,0,0.1);
            }}
            .header {{
                text-align: center;
                padding: 20px;
                background-color: #003366;
                color: white;
                border-radius: 10px 10px 0 0;
            }}
            .content {{
                padding: 20px;
                text-align: center;
            }}
            .otp-code {{
                font-size: 32px;
                font-weight: bold;
                color: #003366;
                letter-spacing: 3px;
                margin: 20px 0;
            }}
            .expiry {{
                color: #666;
                font-size: 14px;
                margin-top: 20px;
            }}
            .footer {{
                text-align: center;
                padding: 20px;
                color: #666;
                font-size: 12px;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>4ttth CentOS VM Authentication</h1>
            </div>
            <div class="content">
                <h2>Your OTP Code</h2>
                <p>Please use the following code to verify your account:</p>
                <div class="otp-code">{otp}</div>
                <p class="expiry">This code will expire in {OTP_EXPIRY//60} minutes.</p>
            </div>
            <div class="footer">
                <p>This is an automated message, please do not reply.</p>
                <p>If you did not request this code, please ignore this email.</p>
            </div>
        </div>
    </body>
    </html>
    """
    send_email(email, "Your 4ttth CentOS VM Authentication Code", html_email, is_html=True)
    return jsonify({"ok":True, "message":"OTP sent to email"})


@app.route("/confirm-otp", methods=["POST"])
def confirm_otp():
    email = request.form.get("email","").strip().lower()
    otp = request.form.get("otp","").strip()
    cur.execute("SELECT otp, expires_at FROM otps WHERE email=? ORDER BY expires_at DESC LIMIT 1", (email,))
    row = cur.fetchone()
    if not row:
        return jsonify({"ok":False,"error":"no otp"}), 400
    _otp, expires_at = row
    if int(time.time()) > expires_at:
        return jsonify({"ok":False,"error":"otp expired"}), 400
    if _otp != otp:
        return jsonify({"ok":False,"error":"wrong otp"}), 400
    cur.execute("UPDATE users SET confirmed=1 WHERE email=?", (email,))
    conn.commit()
    cur.execute("SELECT username FROM users WHERE email=?", (email,))
    username = cur.fetchone()[0]
    if not create_system_user(username):
        return jsonify({"ok":False,"error":"failed to create system user (check sudoers)"}), 500
    return jsonify({"ok":True,"message":"confirmed"})

@app.route("/login", methods=["POST"])
def login():
    email = request.form.get("email","").strip().lower()
    password = request.form.get("password","")
    if check_password(email, password):
        session['email'] = email
        return jsonify({"ok":True})
    return jsonify({"ok":False,"error":"invalid credentials"}), 401

@app.route("/logout")
def logout():
    session.pop("email", None)
    return redirect("/")

@app.route("/terminal")
def terminal_page():
    if not session.get("email"):
        return redirect("/")
    return render_template_string(TERMINAL_HTML, email=session['email'])
clients = {}
user_directories = {}
user_files = {}

def cleanup_user_files(username):
    """Clean up temporary files created for user"""
    try:
        os.remove(f"/tmp/restrictions_{username}.sh")
        os.remove(f"/tmp/profile_{username}.sh")
    except:
        pass

def log_command_output(username, command, output, sid):
    """Log command output to a separate log file"""
    try:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ip_address = request.remote_addr
        log_dir = "/opt/webshell/logs"
        output_log_file = f"{log_dir}/command_outputs.log"

        try:
            os.makedirs(log_dir, exist_ok=True)
            os.chmod(log_dir, 0o755)
        except Exception as e:
            print(f"Error creating/setting permissions on log directory: {e}")
            return

        # Format the log entry with clear separators
        log_entry = f"""
=== Command Execution Log ===
Timestamp: {timestamp}
IP Address: {ip_address}
User: {username}
Command: {command}
Output:
{output}
=== End of Log ===
"""
        try:
            with open(output_log_file, "a", encoding='utf-8') as f:
                f.write(log_entry)
            os.chmod(output_log_file, 0o644)
        except Exception as e:
            print(f"Error writing to output log file: {e}")
            
    except Exception as e:
        print(f"Output logging error: {str(e)}")

def log_command(username, command, sid):
    """Log user commands with timestamp, IP, username, directory and command"""
    try:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ip_address = request.remote_addr
        if sid not in user_directories:
            user_directories[sid] = f"/home/{username}"
        
        current_dir = user_directories[sid]
        command = command.strip()
        if not command:
            return
        if command.startswith('cd '):
            new_dir = command[3:].strip()
            if new_dir:
                if new_dir.startswith('/'):
                    user_directories[sid] = new_dir
                else:
                    user_directories[sid] = os.path.normpath(os.path.join(current_dir, new_dir))
        log_dir = "/opt/webshell/logs"
        try:
            os.makedirs(log_dir, exist_ok=True)
            os.chmod(log_dir, 0o755)
        except Exception as e:
            print(f"Error creating/setting permissions on log directory: {e}")
            return
        log_entry = f"{timestamp} | {ip_address} | {username} | {current_dir} | {command}\n"
        log_file = f"{log_dir}/command_history.log"
        try:
            with open(log_file, "a", encoding='utf-8') as f:
                f.write(log_entry)
            os.chmod(log_file, 0o644)
        except Exception as e:
            print(f"Error writing to log file: {e}")
    
    except Exception as e:
        print(f"Logging error: {str(e)}")
    try:
        for old_sid in list(user_directories.keys()):
            if old_sid not in clients:
                user_directories.pop(old_sid, None)
    except Exception:
        pass

def cleanup_client(sid):
    """Helper function to clean up client resources"""
    client = clients.get(sid)
    if client:
        if 'fd' in client:
            try:
                os.close(client['fd'])
            except OSError:
                pass
        if 'pid' in client:
            try:
                os.kill(client['pid'], 9)
                os.waitpid(client['pid'], 0)
            except (OSError, ProcessLookupError):
                pass
        clients.pop(sid, None)

@socketio.on("connect")
def ws_connect():
    if not session.get("email"):
        return False
    
    sid = request.sid
    email = session['email']
    old_client = clients.get(sid)
    if old_client:
        try:
            os.close(old_client["fd"])
            os.kill(old_client["pid"], 9)
        except (OSError, ProcessLookupError):
            pass
        clients.pop(sid, None)
    cur.execute("SELECT username FROM users WHERE email=? AND confirmed=1", (email,))
    r = cur.fetchone()
    if not r:
        return False
    username = r[0]

    def spawn_shell_for_sid(sid, username):
        master_fd = None
        pid = None
        restrictions_script = """
        # Restrict directory access
        cd() {
            target=$(readlink -f "${1:-.}")
            if [[ "$target" == "/" ]] || [[ "$target" =~ ^/home(/.*)?$ && "$target" != "$HOME"* ]] || [[ "$target" =~ ^/etc(/.*)?$ ]]; then
                echo -e "\033[31mAccess denied to this directory.\033[0m Contact contact@folded.cloud if you think this is an error."
                return 1
            fi
            builtin cd "$@"
        }

        # Restrict ls command
ls() {
    local dir="${1:-.}"
    # If no argument is provided, use current directory
    if [ -z "$1" ]; then
        command ls --hide="passwd"
        return
    fi
    
    # Get absolute path and handle wildcards
    local target
    if [[ "$dir" == /* ]]; then
        target="$dir"
    else
        target="$(pwd)/$dir"
    fi
    target=$(readlink -f "$target" 2>/dev/null || echo "$dir")
    
    # Check if the target is a restricted directory
    if [[ "$target" == "/home" ]] || \
       [[ "$target" == "/home/" ]] || \
       [[ "$target" =~ ^/home/[^/]+$ && "$target" != "$HOME" ]] || \
       [[ "$target" =~ ^/etc(/.+)?$ ]]; then
        echo -e "\033[31mAccess denied to this directory.\033[0m Contact contact@folded.cloud if you think this is an error."
        return 1
    fi
    
    command ls --hide="passwd" "$@"
}

# Block sensitive commands
who() {
    echo -e "\033[31mCommand disabled for security reasons.\033[0m This command only shows the list of users logged in."
    return 1
}

w() {
    echo -e "\033[31mCommand disabled for security reasons.\033[0m A shortcut of the command 'w'."
    return 1
}

users() {
    echo -e "\033[31mCommand disabled for security reasons.\033[0m Prints out all the names of the users on this machine."
    return 1
}

last() {
    echo -e "\033[31mCommand disabled for security reasons.\033[0m Almost like 'who' but it shows all iterations of the login of the users on this machine."
    return 1
}

finger() {
    echo -e "\033[31mCommand disabled for security reasons.\033[0m"
    return 1
}

# Block text processing commands when used on sensitive files
check_sensitive_file() {
    local file="$1"
    # Handle empty input
    if [[ -z "$file" ]]; then
        return 0
    fi
    
    # Handle relative paths
    local full_path
    if [[ "$file" == /* ]]; then
        full_path="$file"
    else
        full_path="$(pwd)/$file"
    fi
    
    # Resolve all symlinks and normalize path
    local real_path
    real_path=$(readlink -f "$full_path" 2>/dev/null || echo "$full_path")
    
    # Check if path contains sensitive directories or files
    # Block common sensitive paths and files
    if [[ "$real_path" == "/etc/passwd" ]] || \
       [[ "$real_path" == "/etc/shadow" ]] || \
       [[ "$real_path" == "/etc/group" ]] || \
       [[ "$real_path" =~ ^/etc/.* ]] || \
       [[ "$real_path" == "/home" ]] || \
       [[ "$real_path" == "/home/" ]] || \
       [[ "$real_path" =~ ^/home/[^/]+$ && "$real_path" != "$HOME" ]] || \
       [[ "$real_path" =~ ^/home/.*/\.\..* ]] || \
       [[ "$real_path" =~ /proc/.* ]] || \
       [[ "$real_path" =~ ^/var/log/.* ]] || \
       [[ "$real_path" =~ ^/root/.* ]] || \
       [[ "$real_path" =~ ^/sys/.* ]] || \
       [[ "$real_path" =~ ^/dev/.* ]] || \
       [[ ("$real_path" =~ ^/home/.* && ! "$real_path" =~ ^"$HOME".*) ]]; then
        echo -e "\033[31mAccess denied to sensitive files. Contact contact@folded.cloud if you think this is an error.\033[0m"
        return 1
    fi
    return 0
}

cat() {
    for arg in "$@"; do
        check_sensitive_file "$arg" || return 1
    done
    command cat "$@"
}

cut() {
    for arg in "$@"; do
        check_sensitive_file "$arg" || return 1
    done
    command cut "$@"
}

awk() {
    for arg in "$@"; do
        check_sensitive_file "$arg" || return 1
    done
    command awk "$@"
}

sed() {
    for arg in "$@"; do
        check_sensitive_file "$arg" || return 1
    done
    command sed "$@"
}


less() {
    for arg in "$@"; do
        if [[ "$arg" == "/etc/passwd" || "$arg" =~ ^/etc/.*shadow$ ]]; then
            echo -e "\033[31mAccess denied to sensitive files. Contact contact@folded.cloud if you think this is an error.\033[0m"
            return 1
        fi
    done
    command less "$@"
}

more() {
    for arg in "$@"; do
        if [[ "$arg" == "/etc/passwd" || "$arg" =~ ^/etc/.*shadow$ ]]; then
            echo -e "\033[31mAccess denied to sensitive files. Contact contact@folded.cloud if you think this is an error.\033[0m"
            return 1
        fi
    done
    command more "$@"
}

grep() {
    for arg in "$@"; do
        if [[ "$arg" == "/etc/passwd" || "$arg" =~ ^/etc/.*shadow$ ]]; then
            echo -e "\033[31mAccess denied to sensitive files. Contact contact@folded.cloud if you think this is an error.\033[0m"
            return 1
        fi
    done
    command grep "$@"
}

# Set restricted PATH and go to home directory
export PATH=/usr/local/bin:/usr/bin:/bin
cd $HOME
"""
        try:
            pid, master_fd = pty.fork()
            
            if pid == 0:
                try:
                    os.environ["PS1"] = "\\u@\\h:\\w\\$ "
                    os.environ["VIRTUAL_ENV"] = ""
                    os.environ["TERM"] = "xterm-256color"
                    temp_script = f"/tmp/restrictions_{username}.sh"
                    with open(temp_script, "w") as f:
                        f.write(restrictions_script)
                    os.chmod(temp_script, 0o755)
                    profile = f"/tmp/profile_{username}.sh"
                    with open(profile, "w") as f:
                        f.write(f'''
# Load restrictions
source {temp_script}
# Export all functions
set -a
source {temp_script}
set +a
''')
                    os.chmod(profile, 0o755)
                    os.execvp("sudo", ["sudo", "-u", username, "/bin/bash", "--rcfile", profile, "-i"])
                except Exception as e:
                    print(f"Child process error: {e}")
                    os._exit(1)
            clients[sid] = {"fd": master_fd, "pid": pid}
            
            try:
                while True:
                    try:
                        rlist, _, _ = select.select([master_fd], [], [], 0.1)
                        if master_fd in rlist:
                            try:
                                data = os.read(master_fd, 4096)
                                if not data:
                                    break
                                text = data.decode(errors="ignore")
                                socketio.emit("term-output", text, to=sid)
                                if sid in command_outputs and command_outputs[sid]["current_command"] is not None:
                                    command_outputs[sid]["output"] += text
                                    if "\n" + username in text and "@" in text and ":" in text and "$" in text:
                                        # Log the command with its output
                                        log_command_output(username, 
                                                         command_outputs[sid]["current_command"],
                                                         command_outputs[sid]["output"],
                                                         sid)
                                        command_outputs[sid]["current_command"] = None
                                        command_outputs[sid]["output"] = ""
                                        
                            except (OSError, IOError):
                                break
                    except (select.error, IOError) as e:
                        if e.args[0] != errno.EINTR:
                            break
            except Exception as e:
                socketio.emit("term-output", f"\r\n[Error: {str(e)}]\r\n", to=sid)
                
        except Exception as e:
            if sid in clients:
                socketio.emit("term-output", f"\r\n[Terminal error: {str(e)}]\r\n", to=sid)
        
        finally:
            cleanup_client(sid)
    banner_width = 60
    def emit_line(text, color=None):
        if color:
            text = f"\033[{color}m{text}\033[0m"
        socketio.emit("term-output", f"\r\n{text}", to=sid)
    emit_line("=" * banner_width, "1;34") 
    emit_line(" Welcome to 4ttth CentOS Virtual Machine >>> folded.cloud v1.3 ".ljust(banner_width), "1;32")
    emit_line("=" * banner_width, "1;34")
    emit_line("")
    emit_line("This environment is intended for educational purposes only, mainly for OSAPP course.".ljust(banner_width), "1;31")  # Yellow notice
    emit_line("TAKE NOTE:".ljust(banner_width), "1;33")
    emit_line("- Please follow proper cyber-etiquette and responsible usage.".ljust(banner_width), "1;33")
    emit_line("- Select and right-click to copy or paste.".ljust(banner_width), "1;33")
    emit_line("- If you are experiencing errors, try refreshing the webpage.".ljust(banner_width), "1;33")
    emit_line("- Report any other errors to contact@folded.cloud if refreshing does not fix it.".ljust(banner_width), "1;33")
    emit_line("")
    emit_line("IMPORTANT WARNINGS:".ljust(banner_width), "1;31")
    emit_line("- Do not run commands as root unless instructed.".ljust(banner_width))
    emit_line("- Avoid modifying system files outside your home directory.".ljust(banner_width))
    emit_line("- Be careful with destructive commands (rm, mkfs, dd, etc.).".ljust(banner_width))
    emit_line("- Respect other users' processes and files.".ljust(banner_width))
    emit_line("- Misuse of this VM may result in loss of access or disciplinary actions.".ljust(banner_width))
    emit_line("")
    emit_line("Join 4ttth if you haven't already:".ljust(banner_width), "1;36")
    emit_line("=" * banner_width, "1;34")
    emit_line("")
    eventlet.spawn_n(spawn_shell_for_sid, sid, username)
command_buffers = {}
command_outputs = {}
@socketio.on("term-input")
def ws_input(data):
    sid = request.sid
    client = clients.get(sid)
    if not client: return
    fd = client["fd"]
    email = session.get('email')
    if email:
        cur.execute("SELECT username FROM users WHERE email=?", (email,))
        r = cur.fetchone()
        if r:
            username = r[0]
            if sid not in command_buffers:
                command_buffers[sid] = ""
            if sid not in command_outputs:
                command_outputs[sid] = {"current_command": None, "output": ""}
            command_buffers[sid] += data
            if '\n' in command_buffers[sid] or '\r' in command_buffers[sid]:
                lines = command_buffers[sid].replace('\r\n', '\n').replace('\r', '\n').split('\n')
                command_buffers[sid] = lines[-1] if not command_buffers[sid].endswith('\n') else ""
                for line in lines[:-1]:
                    if line.strip():
                        command_outputs[sid]["current_command"] = line.strip()
                        command_outputs[sid]["output"] = ""
                        log_command(username, line.strip(), sid)
    try:
        os.write(fd, data.encode())
    except Exception as e:
        print(f"Error writing to terminal: {e}")
    for old_sid in list(command_buffers.keys()):
        if old_sid not in clients:
            command_buffers.pop(old_sid, None)
@socketio.on("disconnect")
def ws_disconnect():
    sid = request.sid
    client = clients.get(sid)
    if client:
        try:
            os.close(client["fd"])
            email = session.get('email')
            if email:
                cur.execute("SELECT username FROM users WHERE email=?", (email,))
                r = cur.fetchone()
                if r:
                    cleanup_user_files(r[0])
        except Exception:
            pass
        clients.pop(sid, None)
INDEX_HTML = """
<!doctype html>
<html>
<head>
    <title>4ttth CentOS VM Login</title>
    <link rel="icon" type="image/png" href="/static/image.png">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        :root {
            --navy-blue: #003366;
            --sky-blue: #5C9DED;
        }
        body {
            background-color: #f8f9fa;
            min-height: 100vh;
            display: flex;
            align-items: center;
        }
        .auth-container {
            max-width: 400px;
            margin: 0 auto;
            padding: 2rem;
            background: white;
            border-radius: 10px;
            box-shadow: 0 0 20px rgba(0,0,0,0.1);
        }
        .logo-container {
            text-align: center;
            margin-bottom: 2rem;
        }
        .logo-container img {
            width: 100px;
            height: 100px;
            margin-bottom: 1rem;
        }
        .btn-primary {
            background-color: var(--navy-blue);
            border-color: var(--navy-blue);
        }
        .btn-primary:hover {
            background-color: var(--sky-blue);
            border-color: var(--sky-blue);
        }
        .form-label {
            color: var(--navy-blue);
        }
        .alert {
            margin-top: 1rem;
        }
        .toggle-link {
            color: var(--sky-blue);
            cursor: pointer;
            text-decoration: underline;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="auth-container">
            <div class="logo-container">
                <img src="/static/image.png" alt="Logo" class="img-fluid">
                <h4 class="text-center" style="color: var(--navy-blue);">4ttth CentOS VM</h4>
            </div>

            <div id="loginForm">
                <form id="login" class="needs-validation">
                    <div class="mb-3">
                        <label class="form-label">Email</label>
                        <input type="email" name="email" class="form-control" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Password</label>
                        <input type="password" name="password" class="form-control" required>
                    </div>
                    <button type="submit" class="btn btn-primary w-100">Login</button>
                    <div class="text-center mt-3">
                        <small>New user? <span class="toggle-link" onclick="showRegister()">Register here</span></small><br>
                        <small>Have an OTP? <span class="toggle-link" onclick="showOTP()">Enter OTP</span></small>
                    </div>
                </form>
                <div id="loginmsg"></div>
            </div>

            <div id="registerForm" style="display: none;">
                <form id="reg" class="needs-validation">
                    <div class="mb-3">
                        <label class="form-label">Email</label>
                        <input type="email" name="email" class="form-control" placeholder="you@folded.cloud" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Password</label>
                        <input type="password" name="password" class="form-control" required>
                    </div>
                    <button type="submit" class="btn btn-primary w-100">Register</button>
                    <div class="text-center mt-3">
                        <small>Already have an account? <span class="toggle-link" onclick="showLogin()">Login here</span></small>
                    </div>
                </form>
                <div id="regmsg"></div>
            </div>

            <div id="otpForm" style="display: none;">
                <form id="otp" class="needs-validation">
                    <div class="mb-3">
                        <label class="form-label">Email</label>
                        <input type="email" name="email" class="form-control" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">OTP Code</label>
                        <input type="text" name="otp" class="form-control" required>
                    </div>
                    <button type="submit" class="btn btn-primary w-100">Verify OTP</button>
                    <div class="text-center mt-3">
                        <small><span class="toggle-link" onclick="showLogin()">Back to Login</span></small>
                    </div>
                </form>
                <div id="otpmsg"></div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        async function post(url, body) {
            const resp = await fetch(url, {method:"POST", body: new URLSearchParams(body)});
            return resp.json().catch(()=>({ok:false}));
        }

        function showMessage(elementId, message, isError = false) {
            const element = document.getElementById(elementId);
            element.innerHTML = `<div class="alert alert-${isError ? 'danger' : 'success'} mt-3">${message}</div>`;
        }

        function showLogin() {
            document.getElementById('loginForm').style.display = 'block';
            document.getElementById('registerForm').style.display = 'none';
            document.getElementById('otpForm').style.display = 'none';
        }

        function showRegister() {
            document.getElementById('loginForm').style.display = 'none';
            document.getElementById('registerForm').style.display = 'block';
            document.getElementById('otpForm').style.display = 'none';
        }

        function showOTP() {
            document.getElementById('loginForm').style.display = 'none';
            document.getElementById('registerForm').style.display = 'none';
            document.getElementById('otpForm').style.display = 'block';
        }

        document.getElementById("reg").onsubmit = async (e) => {
            e.preventDefault();
            const form = new FormData(e.target);
            const res = await post("/register", Object.fromEntries(form));
            if (res.ok) {
                showMessage('regmsg', 'Registration successful! Please check your email for OTP.', false);
                setTimeout(showOTP, 1500);
            } else {
                showMessage('regmsg', res.error || 'Registration failed', true);
            }
        }

        document.getElementById("otp").onsubmit = async (e) => {
            e.preventDefault();
            const res = await post("/confirm-otp", Object.fromEntries(new FormData(e.target)));
            if (res.ok) {
                showMessage('otpmsg', 'OTP verified successfully!', false);
                setTimeout(showLogin, 1500);
            } else {
                showMessage('otpmsg', res.error || 'OTP verification failed', true);
            }
        }

        document.getElementById("login").onsubmit = async (e) => {
            e.preventDefault();
            const res = await post("/login", Object.fromEntries(new FormData(e.target)));
            if (res.ok) {
                window.location="/terminal";
            } else {
                showMessage('loginmsg', res.error || 'Login failed', true);
            }
        }
    </script>
</body>
</html>
"""
TERMINAL_HTML = """
<!doctype html>
<html>
<head>
    <title>4ttth Terminal</title>
    <link rel="icon" type="image/png" href="/static/image.png">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://unpkg.com/xterm/css/xterm.css" />
    <style>
        :root {
            --navy-blue: #003366;
            --sky-blue: #5C9DED;
        }
        body {
            background-color: #f8f9fa;
            min-height: 100vh;
        }
        .header {
            background-color: var(--navy-blue);
            color: white;
            padding: 1rem;
            margin-bottom: 2rem;
        }
        .header a {
            color: white;
            text-decoration: none;
        }
        .header a:hover {
            color: var(--sky-blue);
        }
    </style>
</head>
<body>
    <div class="header d-flex justify-content-between align-items-center">
        <div>Logged in as: {{email}}</div>
        <a href="/logout" class="btn btn-outline-light">Logout</a>
    </div>
    <div class="container">
        <div id="terminal" style="width:100%; height:70vh; border:1px solid #ddd; border-radius:5px;"></div>
        <p style="color: gray;">All rights reserved. folded.cloud. Intended for OSAPP Course only. Developed by: <a href="https://github.com/sseccatoor">sseccatoor</a>.</p>
    </div>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.7.2/socket.io.min.js"></script>
    <script src="https://unpkg.com/xterm/lib/xterm.js"></script>
    <script src="https://unpkg.com/xterm-addon-fit/lib/xterm-addon-fit.js"></script>
    <script>
        const socket = io({transprots: ['websocket']});
        const term = new Terminal({
            cols: 120,  // Increased from default (80) by roughly 25%
            rows: 30,
            fontSize: 14,
            fontFamily: 'monospace',
            lineHeight: 1.2,
            scrollback: 1000,
            cursorBlink: true,
            cursorStyle: 'block',
            windowsMode: true // This helps with line wrapping issues
        });
        term.open(document.getElementById('terminal'));
        
        // Fit terminal to container
        const fitAddon = new FitAddon.FitAddon();
        term.loadAddon(fitAddon);
        fitAddon.fit();
        
        // Handle window resizing
        window.addEventListener('resize', () => {
            fitAddon.fit();
        });
        
        term.onData(d => {
            socket.emit("term-input", d);
        });
        socket.on("term-output", d => {
            term.write(d);
        });
        socket.on("connect_error", (err) => {
            term.write("\\r\\n[connect error] "+err+"\\r\\n");
        });
    </script>
</body>
</html>
"""

if __name__ == "__main__":
    socketio.run(app, host="127.0.0.1", port=5000, debug=False)


