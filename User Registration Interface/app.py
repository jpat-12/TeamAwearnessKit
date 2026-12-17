"""TAK Server self-registration page.

Security notes (see the PR that introduced them):
- The TAK UserManager is run with an argument list, never through a shell, so
  form input can't become a command.
- Every field is validated before anything runs.
- New accounts go into a holding group (REGISTRATION_GROUP, default
  "pending-approval") that should have no access in TAK Server. An admin
  approves a user by moving them into a real group.
- Debug mode is off and the service runs as the unprivileged `tak` user.
"""
import os
import re
import subprocess

from flask import Flask, render_template, request, send_from_directory

APP_DIR = os.environ.get("REGISTRATION_APP_DIR", "/opt/user-registration")
USER_MANAGER_JAR = os.environ.get("TAK_USER_MANAGER_JAR", "/opt/tak/utils/UserManager.jar")
REGISTRATION_GROUP = os.environ.get("REGISTRATION_GROUP", "pending-approval")

app = Flask(__name__, template_folder=APP_DIR)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(\.[A-Za-z0-9\-]{1,63})+")
NAME_RE = re.compile(r"[A-Za-z0-9 .,'\-]{1,80}")
CAPID_RE = re.compile(r"[0-9]{1,10}")
PHONE_RE = re.compile(r"[0-9 ()+.\-]{0,25}")
GROUP_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")


@app.route('/')
def index():
    return send_from_directory(APP_DIR, 'create_account.html')


def _page(**kwargs):
    return render_template('create_account.html', **kwargs)


@app.route('/create', methods=['POST'])
def create_account():
    agency_name = request.form.get('agency_name', '').strip()
    first_name = request.form.get('first_name', '').strip()
    last_name = request.form.get('last_name', '').strip()
    capid = request.form.get('capid', '').strip()
    email = request.form.get('email', '').strip()
    phone = request.form.get('phone', '').strip()
    password = request.form.get('password1', '')
    password2 = request.form.get('password2', password)

    if not all([agency_name, first_name, last_name, email, password]):
        return _page(error_required_fields="All required fields must be filled."), 400

    if not (NAME_RE.fullmatch(agency_name) and NAME_RE.fullmatch(first_name)
            and NAME_RE.fullmatch(last_name) and EMAIL_RE.fullmatch(email)
            and (not capid or CAPID_RE.fullmatch(capid))
            and PHONE_RE.fullmatch(phone)):
        return _page(error_invalid_format="One or more fields are not in a valid format."), 400

    if password != password2 or not validate_password(password):
        return _page(error_invalid_format="Password does not meet security requirements."), 400

    # TAK usernames can't contain '@'.
    username = email.replace('@', '-').lower()

    command = [
        "java", "-jar", USER_MANAGER_JAR,
        "usermod", "-p", password, "-ig", REGISTRATION_GROUP, username,
    ]
    try:
        # Argument list, no shell: nothing in the form is interpreted.
        subprocess.run(command, check=True, timeout=60,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return _page(error_invalid_format="An error occurred while creating the account."), 500

    return _page(success_message="Request received. An administrator will approve your account.")


def validate_password(password):
    if len(password) < 15 or len(password) > 128:
        return False
    # A leading '-' would be read as an option by UserManager.
    if password.startswith('-'):
        return False
    if any(c.isspace() or not c.isprintable() for c in password):
        return False
    if not re.search(r'[a-z]', password):
        return False
    if not re.search(r'[A-Z]', password):
        return False
    if not re.search(r'\d', password):
        return False
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>/?]', password):
        return False
    return True


if __name__ == '__main__':
    if not GROUP_RE.fullmatch(REGISTRATION_GROUP):
        raise SystemExit("REGISTRATION_GROUP must be letters, digits, _ or -")
    # Certificate paths come from the environment, e.g.
    # /etc/letsencrypt/live/<your-host>/fullchain.pem and privkey.pem.
    ssl_context = (
        os.environ["REGISTRATION_TLS_CERT"],
        os.environ["REGISTRATION_TLS_KEY"],
    )
    app.run(debug=False,
            host=os.environ.get("REGISTRATION_BIND", "0.0.0.0"),
            port=int(os.environ.get("REGISTRATION_PORT", "8447")),
            ssl_context=ssl_context)
