
# ==========================================================
# PUBLIC GITHUB VERSION
# Sensitive values replaced with placeholders.
#
# REQUIRED ENVIRONMENT VARIABLES
#
# Meraki API Key
#   setx MERAKI_API_KEY "<API_KEY>" /M
#
# Optional Webhook Example
#   setx MERAKI_WEBHOOK_URL "<WEBHOOK_URL>" /M
#
# Replace placeholders:
#
# <ORG_NAME>
# <ORG_DOMAIN>
# <HELPDESK_EMAIL>
# <TICKETING_SYSTEM>
# <ORG_LOGO_FILE>
#
# ==========================================================

import os
import requests
import json
from datetime import datetime

CLIENT_ID = os.environ.get("MERAKI_CLIENT_ID")
CLIENT_SECRET = os.environ.get("MERAKI_CLIENT_SECRET")
REDIRECT_URI = "<WEBHOOK_URL>"

AUTH_URL = "<WEBHOOK_URL>"
TOKEN_URL = "<WEBHOOK_URL>"
BASE_URL = "<WEBHOOK_URL>"

if not CLIENT_ID or not CLIENT_SECRET:
    raise Exception("MERAKI_CLIENT_ID or MERAKI_CLIENT_SECRET not set")

def build_auth_url():
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "read:organizations read:licenses read:devices",
        "state": "secure_random_string"
    }
    r = requests.Request("GET", AUTH_URL, params=params).prepare()
    return r.url

def exchange_code_for_token(code):
    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "redirect_uri": REDIRECT_URI
    }

    r = requests.post(TOKEN_URL, data=payload)
    r.raise_for_status()
    return r.json()

def meraki_get(token, endpoint):
    headers = {
        "Authorization": "Bearer {0}".format(token),
        "Accept": "application/json"
    }

    r = requests.get(BASE_URL + endpoint, headers=headers)
    r.raise_for_status()
    return r.json()

if __name__ == "__main__":

    print("Go to this URL in your browser:")
    print(build_auth_url())

    code = input("Paste returned code here: ")

    token_response = exchange_code_for_token(code)

    access_token = token_response["access_token"]

    orgs = meraki_get(access_token, "/organizations")

    print(json.dumps(orgs, indent=4))