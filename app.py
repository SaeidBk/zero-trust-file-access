import os
import time
import json
import hashlib
import subprocess
from flask import Flask, request, session, redirect
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

def log_action(username, action, ip):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open("audit_log.txt", "a") as f:
        f.write(f"{timestamp} | {username} | {ip} | {action}\n")

def get_file_hash(file_path):
    with open(file_path, "rb") as f:
        content = f.read()
    return hashlib.sha256(content).hexdigest()

def get_years_list():
    years = []
    for item in os.listdir(PROJECTS_ROOT):
        item_path = os.path.join(PROJECTS_ROOT, item)
        if os.path.isdir(item_path) and item not in ["venv", "__pycache__", "file-access-control"]:
            years.append(item)
    years.sort(reverse=True)
    return years

def get_projects_in_year(year):
    year_path = os.path.join(PROJECTS_ROOT, year)
    projects = []
    for item in os.listdir(year_path):
        item_path = os.path.join(year_path, item)
        if os.path.isdir(item_path):
            projects.append(item)
    return projects

def logout_link():
    return '<br><a href="/logout">Logout</a>'

def nav_bar(username):
    is_admin = users_data[username]["role"] == "admin"
    links = '<a href="/dashboard">Dashboard</a>'
    if is_admin:
        links += ' &nbsp;|&nbsp; <a href="/admin">Admin</a>'
        links += ' &nbsp;|&nbsp; <a href="/signup">Create User</a>'
    links += ' &nbsp;|&nbsp; <a href="/logout">Logout</a>'
    return f'<div class="navbar">{links}</div>'

def is_password_strong_enough(password, username):
    if len(password) < 8:
        return False
    if username.lower() in password.lower():
        return False
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    categories_met = sum([has_upper, has_lower, has_digit, has_symbol])
    return categories_met >= 3

def page_style():
    return """
    <style>
        body { font-family: -apple-system, Segoe UI, Roboto, sans-serif; background: #f5f6f8; color: #1f2430; margin: 0; padding: 24px; }
        h2 { font-size: 20px; margin: 0 0 16px; color: #1f2430; }
        table { border-collapse: collapse; width: 100%; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.08); margin-bottom: 24px; }
        th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid #eaecf0; font-size: 14px; }
        th { background: #f0f1f4; font-weight: 600; color: #555; }
        tr:last-child td { border-bottom: none; }
        .card { background: white; border-radius: 8px; padding: 16px 20px; margin-bottom: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
        .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: 600; }
        .badge-write { background: #e6f4ea; color: #1e7b34; }
        .badge-read { background: #eef1f7; color: #4a5568; }
        button, .btn { background: #2f6fed; color: white; border: none; padding: 6px 12px; border-radius: 6px; font-size: 13px; cursor: pointer; }
        button.danger { background: #e5484d; }
        select, input[type=text], input[type=password] { padding: 6px 10px; border: 1px solid #d7dbe3; border-radius: 6px; font-size: 14px; margin: 4px 0; }
        a { color: #2f6fed; text-decoration: none; }
        a:hover { text-decoration: underline; }
        .navbar { background: white; padding: 10px 16px; border-radius: 8px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); font-size: 14px; }
        details { background: white; border-radius: 8px; margin-bottom: 10px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
        summary { padding: 12px 16px; cursor: pointer; font-weight: 600; list-style: none; }
        summary::-webkit-details-marker { display: none; }
        .project-row { display: flex; justify-content: space-between; align-items: center; padding: 8px 16px; border-top: 1px solid #eaecf0; font-size: 14px; }
        .perm-item { display: block; margin-bottom: 6px; white-space: nowrap; }
        .perm-item form { display: inline; margin-left: 6px; }
    </style>
    """


class FileChangeHandler(FileSystemEventHandler):
    def __init__(self):
        self.last_logged = {}

    def should_log(self, path):
        now = time.time()
        last_time = self.last_logged.get(path, 0)
        if now - last_time > 1:
            self.last_logged[path] = now
            return True
        return False

    def on_modified(self, event):
        if not event.is_directory and self.should_log(event.src_path):
            log_action("system", f"File modified (detected by monitor): {event.src_path}", "N/A")

    def on_created(self, event):
        if not event.is_directory and self.should_log(event.src_path):
            log_action("system", f"File created (detected by monitor): {event.src_path}", "N/A")

    def on_deleted(self, event):
        if not event.is_directory and self.should_log(event.src_path):
            log_action("system", f"File deleted (detected by monitor): {event.src_path}", "N/A")


app = Flask(__name__)

app.secret_key = "change-this-later-to-something-random"
PROJECTS_ROOT = ".."

with open("users.json") as f:
    users_data = json.load(f)

@app.route("/")
def home():
    return page_style() + """
    <div class="card" style="max-width:320px; margin:80px auto;">
        <h2>Sign in</h2>
        <form action="/login" method="POST">
            <input type="text" name="username" placeholder="Username" style="width:100%; box-sizing:border-box;"><br>
            <input type="password" name="password" placeholder="Password" style="width:100%; box-sizing:border-box;"><br>
            <button type="submit" style="width:100%; margin-top:8px;">Log in</button>
        </form>
    </div>
    """

@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    if username in users_data and check_password_hash(users_data[username]["password"], password):
        log_action(username, "Successful login", request.remote_addr)
        session["username"] = username
        return redirect("/dashboard")
    else:
        log_action(username, "Failed login", request.remote_addr)
        return "Invalid username or password"

@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return "You are not logged in."

    username = session["username"]
    is_admin = users_data[username]["role"] == "admin"

    output = page_style()
    output += f"<h2>Welcome, {username}</h2>"

    if is_admin:
        output += f'<div class="card">You have admin access. <a href="/admin">Go to Admin Panel</a></div>'
    else:
        output += '<div class="card"><h2 style="margin-bottom:12px;">Years</h2>'
        for year in get_years_list():
            output += f'<div class="project-row" style="border-top:none; border-bottom:1px solid #eaecf0;"><a href="/project/{year}">{year}</a></div>'
        output += '</div>'

    output += nav_bar(username)
    return output


@app.route("/project/<year>")
def year_view(year):
    if "username" not in session:
        log_action("unknown", f"Unauthenticated attempt to access {year}", request.remote_addr)
        return "You are not logged in."

    username = session["username"]
    is_admin = users_data[username]["role"] == "admin"

    log_action(username, f"Viewed year {year}", request.remote_addr)

    output = page_style()
    output += f"<h2>{year}</h2><div class='card'>"
    for proj in get_projects_in_year(year):
        key = f"{year}/{proj}"
        has_access = is_admin or key in users_data[username]["permissions"]
        if has_access:
            output += f'<div class="project-row" style="border-top:none; border-bottom:1px solid #eaecf0;"><a href="/project/{year}/{proj}">{proj}</a><span class="badge badge-read">access</span></div>'
        else:
            output += f'<div class="project-row" style="border-top:none; border-bottom:1px solid #eaecf0; color:#aaa;"><span>{proj}</span><span style="font-size:12px;">no access</span></div>'
    output += "</div>"

    return output + nav_bar(username)


@app.route("/project/<year>/<project_name>")
def project(year, project_name):
    key = f"{year}/{project_name}"

    if "username" not in session:
        log_action("unknown", f"Unauthenticated attempt to access {key}", request.remote_addr)
        return "You are not logged in."

    username = session["username"]
    is_admin = users_data[username]["role"] == "admin"

    if is_admin or key in users_data[username]["permissions"]:
        log_action(username, f"Access granted to {key}", request.remote_addr)
        access_level = "write" if is_admin else users_data[username]["permissions"][key]
        badge_class = "badge-write" if access_level == "write" else "badge-read"

        project_path = os.path.join(PROJECTS_ROOT, year, project_name)
        files = os.listdir(project_path)

        output = page_style()
        output += f"<h2>{key} <span class='badge {badge_class}'>{access_level}</span></h2><div class='card'>"
        if files:
            for filename in files:
                output += f'<div class="project-row" style="border-top:none; border-bottom:1px solid #eaecf0;"><a href="/project/{year}/{project_name}/{filename}">{filename}</a></div>'
        else:
            output += "<span style='color:#999'>(no files)</span>"
        output += "</div>"

        return output + nav_bar(username)
    else:
        log_action(username, f"Access denied to {key}", request.remote_addr)
        return page_style() + f"<div class='card'>{username} has no access to {key}.</div>" + nav_bar(username)


@app.route("/project/<year>/<project_name>/<filename>")
def view_file(year, project_name, filename):
    key = f"{year}/{project_name}"

    if "username" not in session:
        log_action("unknown", f"Unauthenticated attempt to access {key}/{filename}", request.remote_addr)
        return "You are not logged in."

    username = session["username"]
    is_admin = users_data[username]["role"] == "admin"

    if is_admin or key in users_data[username]["permissions"]:
        log_action(username, f"Access granted to {key}/{filename}", request.remote_addr)
        access_level = "write" if is_admin else users_data[username]["permissions"][key]

        file_path = os.path.join(PROJECTS_ROOT, year, project_name, filename)

        with open(file_path) as f:
            content = f.read()

        output = page_style()
        output += f"<h2>{key}/{filename}</h2>"
        output += f"<div class='card'><pre style='white-space:pre-wrap; font-family:inherit;'>{content}</pre></div>"
        return output + nav_bar(username)
    else:
        log_action(username, f"Access denied to {key}/{filename}", request.remote_addr)
        return page_style() + f"<div class='card'>{username} has no access to {key}.</div>" + nav_bar(username)


@app.route("/baseline/<year>/<project_name>")
def baseline(year, project_name):
    if os.path.exists("hashes.json"):
        with open("hashes.json") as f:
            hashes = json.load(f)
    else:
        hashes = {}

    project_path = os.path.join(PROJECTS_ROOT, year, project_name)
    files = os.listdir(project_path)
    saved = []

    for filename in files:
        file_path = os.path.join(project_path, filename)
        if os.path.isfile(file_path):
            file_hash = get_file_hash(file_path)
            hashes[file_path] = file_hash
            saved.append(filename)

    with open("hashes.json", "w") as f:
        json.dump(hashes, f)

    return f"Baseline saved for {len(saved)} files in {year}/{project_name}: {', '.join(saved)}"


@app.route("/check/<year>/<project_name>")
def check(year, project_name):
    if not os.path.exists("hashes.json"):
        return "No baseline saved yet."

    with open("hashes.json") as f:
        hashes = json.load(f)

    project_path = os.path.join(PROJECTS_ROOT, year, project_name)
    files = os.listdir(project_path)
    output = f"<h2>Integrity check for {year}/{project_name}</h2>"

    for filename in files:
        file_path = os.path.join(project_path, filename)
        if not os.path.isfile(file_path):
            continue

        if file_path not in hashes:
            output += f"{filename}: no baseline saved<br>"
            continue

        saved_hash = hashes[file_path]
        current_hash = get_file_hash(file_path)

        if current_hash == saved_hash:
            output += f"{filename}: unchanged<br>"
        else:
            username = session.get("username", "system")
            log_action(username, f"FILE INTEGRITY ALERT: {file_path} has been modified!", request.remote_addr)
            output += f"{filename}: <b>CHANGED</b> (saved: {saved_hash[:8]}..., current: {current_hash[:8]}...)<br>"

    return output

@app.route("/signup")
def signup():
    if "username" not in session:
        return "You are not logged in."

    username = session["username"]
    if users_data[username]["role"] != "admin":
        return "You do not have permission to access this page."

    output = page_style()
    output += """
    <div class="card" style="max-width:320px;">
        <h2>Create Account</h2>
        <form action="/create_user" method="POST">
            <input type="text" name="username" placeholder="Username" style="width:100%; box-sizing:border-box;"><br>
            <input type="password" name="password" placeholder="Password" style="width:100%; box-sizing:border-box;"><br>
            <button type="submit" style="width:100%; margin-top:8px;">Create Account</button>
        </form>
    </div>
    """
    return output + nav_bar(username)

@app.route("/create_user", methods=["POST"])
def create_user():
    if "username" not in session:
        return "You are not logged in."

    admin_username = session["username"]
    if users_data[admin_username]["role"] != "admin":
        return "You do not have permission to do this."

    username = request.form["username"]
    password = request.form["password"]

    if not is_password_strong_enough(password, username):
        return "Password too weak. It needs to be at least 8 characters and include at least 3 of: uppercase, lowercase, numbers, symbols." + nav_bar(admin_username)

    check = subprocess.run(["net", "user", username], capture_output=True, text=True)
    if check.returncode == 0:
        return f"A Windows account named '{username}' already exists. Choose a different username." + nav_bar(admin_username)

    hashed = generate_password_hash(password)

    if os.path.exists("users.json"):
        with open("users.json") as f:
            current_users = json.load(f)
    else:
        current_users = {}

    current_users[username] = {
        "password": hashed,
        "permissions": {},
        "role": "employee"
    }

    with open("users.json", "w") as f:
        json.dump(current_users, f)

    users_data[username] = current_users[username]

    result = subprocess.run(["net", "user", username, password, "/add", "/y"], capture_output=True, text=True)
    print("NET USER OUTPUT:", result.stdout)
    print("NET USER ERROR:", result.stderr)

    for year in get_years_list():
        year_path = os.path.join(PROJECTS_ROOT, year)
        subprocess.run(["icacls", PROJECTS_ROOT, "/grant", f"{username}:(RX)"])

    log_action(admin_username, f"Created new user: {username}", request.remote_addr)
    return f"User {username} created successfully."

@app.route("/logout")
def logout():
    if "username" in session:
        username = session["username"]
        log_action(username, "Logged out", request.remote_addr)
        session.pop("username", None)

    return redirect("/")

@app.route("/admin")
def admin():
    if "username" not in session:
        return "You are not logged in."

    current_user = session["username"]
    if users_data[current_user]["role"] != "admin":
        return "You do not have permission to access this page."

    output = page_style()
    output += "<h2>All Users</h2>"
    output += "<table><tr><th>Username</th><th>Role</th><th>Permissions</th><th></th></tr>"

    for username, info in users_data.items():
        if info["role"] == "admin":
            continue

        if info["permissions"]:
            perms_html = ""
            sorted_perms = sorted(info["permissions"].items(), key=lambda item: item[0].split("/")[0], reverse=True)
            for key, level in sorted_perms:
                badge_class = "badge-write" if level == "write" else "badge-read"
                perms_html += f"""
                <div class="perm-item">
                    <span class="badge {badge_class}">{key}: {level}</span>
                    <form action="/revoke_permission" method="POST" style="display:inline">
                        <input type="hidden" name="username" value="{username}">
                        <input type="hidden" name="project" value="{key}">
                        <button type="submit" class="danger" style="padding:2px 8px; font-size:11px;">Revoke</button>
                    </form>
                </div>
                """
        else:
            perms_html = "<span style='color:#999'>(none)</span>"

        output += f"""
        <tr>
            <td>{username}</td>
            <td>{info['role']}</td>
            <td>{perms_html}</td>
            <td>
                <form action="/delete_user" method="POST">
                    <input type="hidden" name="username" value="{username}">
                    <button type="submit" class="danger">Delete</button>
                </form>
            </td>
        </tr>
        """

    output += "</table>"

    # Projects grouped by year, collapsible so it stays manageable at scale
    output += "<h2>Projects</h2>"
    for year in get_years_list():
        projects = get_projects_in_year(year)
        output += f"<details><summary>{year} ({len(projects)} project{'s' if len(projects) != 1 else ''})</summary>"
        for proj in projects:
            output += f'<div class="project-row"><span>{proj}</span></div>'
        output += "</details>"

    project_options = ""
    for year in get_years_list():
        for proj in get_projects_in_year(year):
            key = f"{year}/{proj}"
            project_options += f'<option value="{key}">{key}</option>'

    user_options = ""
    for username, info in users_data.items():
        if info["role"] != "admin":
            user_options += f'<option value="{username}">{username}</option>'

    year_options = ""
    for year in get_years_list():
        year_options += f'<option value="{year}">{year}</option>'

    output += f"""
    <div class="card">
        <h2>Create New Project</h2>
        <form action="/create_project" method="POST">
            Year: <select name="year">{year_options}</select><br>
            Project name: <input type="text" name="project_name" placeholder="e.g. ProjectZ"><br>
            <button type="submit" style="margin-top:8px;">Create Project</button>
        </form>
    </div>
    """
    
    output += f"""
    <div class="card">
        <h2>Grant Permission</h2>
        <form action="/grant_permission" method="POST">
            Username: <select name="username">{user_options}</select><br>
            Project: <select name="project">{project_options}</select><br>
            Access level:
            <select name="level">
                <option value="read">read</option>
                <option value="write">write</option>
            </select><br>
            <button type="submit" style="margin-top:8px;">Grant</button>
        </form>
    </div>
    """

    output += nav_bar(current_user)
    return output


@app.route("/grant_permission", methods=["POST"])
def grant_permission():
    if "username" not in session:
        return "You are not logged in."

    admin_username = session["username"]
    if users_data[admin_username]["role"] != "admin":
        return "You do not have permission to do this."

    target_username = request.form["username"]
    key = request.form["project"]
    level = request.form["level"]
    year, project_name = key.split("/", 1)

    with open("users.json") as f:
        current_users = json.load(f)

    if target_username not in current_users:
        return f"User {target_username} does not exist."

    current_users[target_username]["permissions"][key] = level

    with open("users.json", "w") as f:
        json.dump(current_users, f)

    users_data[target_username]["permissions"][key] = level

    year_path = os.path.join(PROJECTS_ROOT, year)
    subprocess.run(["icacls", year_path, "/grant", f"{target_username}:(RX)"])

    project_path = os.path.join(PROJECTS_ROOT, year, project_name)
    permission_flag = "R" if level == "read" else "RW"
    subprocess.run(["icacls", project_path, "/grant", f"{target_username}:(OI)(CI){permission_flag}"])

    log_action(admin_username, f"Granted {level} access to {key} for {target_username}", request.remote_addr)
    return redirect("/admin")

@app.route("/revoke_permission", methods=["POST"])
def revoke_permission():
    if "username" not in session:
        return "You are not logged in."

    admin_username = session["username"]
    if users_data[admin_username]["role"] != "admin":
        return "You do not have permission to do this."

    target_username = request.form["username"]
    key = request.form["project"]
    year, project_name = key.split("/", 1)

    with open("users.json") as f:
        current_users = json.load(f)

    if target_username not in current_users:
        return f"User {target_username} does not exist."

    if key in current_users[target_username]["permissions"]:
        del current_users[target_username]["permissions"][key]

    with open("users.json", "w") as f:
        json.dump(current_users, f)

    if key in users_data[target_username]["permissions"]:
        del users_data[target_username]["permissions"][key]

    project_path = os.path.join(PROJECTS_ROOT, year, project_name)
    subprocess.run(["icacls", project_path, "/remove", target_username])

    log_action(admin_username, f"Revoked access to {key} for {target_username}", request.remote_addr)

    return redirect("/admin")


@app.route("/delete_user", methods=["POST"])
def delete_user():
    if "username" not in session:
        return "You are not logged in."

    admin_username = session["username"]
    if users_data[admin_username]["role"] != "admin":
        return "You do not have permission to do this."

    target_username = request.form["username"]

    with open("users.json") as f:
        current_users = json.load(f)

    if target_username not in current_users:
        return f"User {target_username} does not exist."

    del current_users[target_username]

    with open("users.json", "w") as f:
        json.dump(current_users, f)

    del users_data[target_username]

    # Delete the real Windows account too
    subprocess.run(["net", "user", target_username, "/delete"])

    log_action(admin_username, f"Deleted user: {target_username}", request.remote_addr)
    return redirect("/admin")


@app.route("/create_project", methods=["POST"])
def create_project():
    if "username" not in session:
        return "You are not logged in."

    admin_username = session["username"]
    if users_data[admin_username]["role"] != "admin":
        return "You do not have permission to do this."

    year = request.form["year"]
    project_name = request.form["project_name"]

    project_path = os.path.join(PROJECTS_ROOT, year, project_name)

    if os.path.exists(project_path):
        return f"Project {year}/{project_name} already exists." + nav_bar(admin_username)

    os.makedirs(project_path)

    observer.schedule(FileChangeHandler(), path=project_path, recursive=True)

    log_action(admin_username, f"Created new project folder: {year}/{project_name}", request.remote_addr)
    return redirect("/admin")


observer = Observer()

if __name__ == "__main__":
    for year in get_years_list():
        for proj in get_projects_in_year(year):
            observer.schedule(FileChangeHandler(), path=os.path.join(PROJECTS_ROOT, year, proj), recursive=True)
    observer.start()

    app.run(debug=True, use_reloader=False, host="0.0.0.0")