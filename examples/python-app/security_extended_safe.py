import os
import json
import hashlib
import subprocess
import yaml
import requests
from flask import request, render_template


# 1. Safe subprocess without shell=True
def run_cmd_safe(host):
    return subprocess.run(['ping', '-c', '1', host], shell=False, check=True)


# 2. Safe auto-escaped template file
def render_greeting_safe():
    name = request.args.get('name', 'guest')
    return render_template('profile.html', name=name)


# 3. Safe JSON parsing instead of pickle
def load_session_safe():
    return json.loads(request.data.decode('utf-8'))


# 4. Safe YAML loading
def parse_manifest_safe(raw_yaml):
    return yaml.safe_load(raw_yaml)


# 5. Fixed allowlisted outbound request with timeout
def fetch_webhook_safe():
    return requests.get('https://api.example.com/status', timeout=5)


# 6. Basename confined file read
def read_report_safe(filename):
    safe_name = os.path.basename(filename)
    with open(os.path.join('/var/app/reports', safe_name), 'r') as f:
        return f.read()


# 7. Strong SHA-256 Hash
def hash_token_safe(raw_token):
    return hashlib.sha256(raw_token.encode()).hexdigest()


# 8. TLS verification enabled
def fetch_internal_safe():
    return requests.get('https://internal.example.com/status', verify=True, timeout=5)


# 9. Required env var without hardcoded fallback
def get_signing_secret_safe():
    return os.environ['JWT_SECRET']
