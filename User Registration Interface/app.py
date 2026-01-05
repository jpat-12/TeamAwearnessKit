from flask import Flask, request, render_template, send_from_directory
import subprocess
import os
import re
import smtplib
from email.message import EmailMessage

app = Flask(__name__, template_folder='/opt/user-registration')

@app.route('/')
def index():
    return send_from_directory('/opt/user-registration/', 'create_account.html')


@app.route('/create', methods=['POST'])  # Ensure this is POST
def create_account():
    if request.method == 'POST':
        # Get form data
        agency_name = request.form.get('agency_name')
        first_name = request.form.get('first_name')
        last_name = request.form.get('last_name')
        capid = request.form.get('capid')
        email = request.form.get('email')
        phone = request.form.get('phone')
        password = request.form.get('password1')

        # Validate required fields
        if not all([agency_name, first_name, last_name, email, password]):
            return render_template('create_account.html', error_required_fields="All required fields must be filled.")

        # Validate password
        if not validate_password(password):
            return render_template('create_account.html', error_invalid_format="Password does not meet security requirements.")

        # Replace '@' with '-' in email
        modified_email = email.replace('@', '-')

        # Execute the command
        command = f"java -jar /opt/tak/utils/UserManager.jar usermod -p {password} -ig auto-registration {modified_email}"
        try:
            subprocess.run(command, shell=True, check=True)
            return render_template('create_account.html', success_message="Account created successfully!")
        except subprocess.CalledProcessError:
            return render_template('create_account.html', error_invalid_format="An error occurred while creating the account.")

    return render_template('create_account.html')

def validate_password(password):
    # Password validation logic
    if len(password) < 15:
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
    ssl_context = (
        '/etc/letsencrypt/live/takserver.example.org/cert.pem',
        '/etc/letsencrypt/live/takserver.example.org/privkey.pem',
    )
    
    app.run(debug=True, host='0.0.0.0', port=8447, ssl_context=ssl_context)