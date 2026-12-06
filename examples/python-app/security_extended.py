import os
import hashlib
import pickle
import subprocess
import yaml
import requests
from flask import request, render_template_string


# 1. Command Injection via subprocess shell=True (SEC-INJ-003)
def run_cmd_unsafe(cmd):
    return subprocess.Popen(cmd, shell=True)


# 2. Server-Side Template Injection (SEC-INJ-005)
def render_greeting_unsafe():
    return render_template_string(request.args.get('tpl', ''))



# 3. Insecure Pickle Deserialization (SEC-INJ-006)
def load_session_unsafe():
    return pickle.loads(request.data)


# 4. Unsafe YAML Deserialization (SEC-INJ-006)
def parse_manifest_unsafe(raw_yaml):
    return yaml.unsafe_load(raw_yaml)


# 5. Server-Side Request Forgery (SEC-SRF-001)
def fetch_webhook_unsafe():
    target_url = request.args.get('url')
    return requests.get(target_url, timeout=5)


# 6. Path Traversal in open() (SEC-FILE-001)
def read_report_unsafe():
    with open(request.args.get('path'), 'r') as f:
        return f.read()


# 7. Weak MD5 Hash (SEC-CRYPTO-001)
def hash_token_unsafe(raw_token):
    return hashlib.md5(raw_token.encode()).hexdigest()


# 8. Disabled TLS Verification (SEC-CRYPTO-005)
def fetch_internal_unsafe():
    return requests.get('https://internal.example.com/status', verify=False, timeout=5)


# 9. Hardcoded Environment Fallback Secret (SEC-SEC-001)
def get_signing_secret_unsafe():
    return os.getenv('JWT_SECRET', 'hardcoded-py-secret-42')
