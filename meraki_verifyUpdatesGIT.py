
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

import meraki
import os
import re
import requests
from datetime import datetime, timezone

# ==========================================================
# CONFIG
# ==========================================================

LOG_ROOT = r"C:\LOGS\Meraki"

API_KEY = os.environ.get("MERAKI_API_KEY")
TEAMS_WEBHOOK = os.environ.get("MERAKI_TEAMS_WEBHOOK")

if not API_KEY:
    raise Exception("MERAKI_API_KEY not set")

dashboard = meraki.DashboardAPI(
    API_KEY,
    suppress_logging=True,
    maximum_retries=3
)

# ==========================================================
# UTIL
# ==========================================================

def sanitize_org(name):
    name = name.strip()
    name = re.sub(r",", "", name)
    name = re.sub(r"(?i)\bLLC\b", "", name)
    name = re.sub(r"\s+", "_", name)
    name = re.sub(r"_+$", "", name)
    return name

def send_teams_message(text):
    if not TEAMS_WEBHOOK:
        return
    try:
        requests.post(TEAMS_WEBHOOK, json={"text": text}, timeout=10)
    except:
        pass

def prepend_log(path, block):
    old = ""
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            old = f.read()
    with open(path, "w", encoding="utf-8") as f:
        f.write(block + "\n" + old)

def get_last_scheduled_version(txt_file, org, network, product):
    if not os.path.exists(txt_file):
        return None

    with open(txt_file, "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("SCHEDULED|"):
                parts = line.strip().split("|")
                if len(parts) < 7:
                    continue
                if parts[1] == org and parts[2] == network and parts[3] == product:
                    for segment in parts:
                        if segment.startswith("To="):
                            return segment.replace("To=", "").strip()
    return None

# ==========================================================
# EXECUTION
# ==========================================================

success = []
fail = []
skipped = []

orgs = dashboard.organizations.getOrganizations()

for org in orgs:

    org_id = org["id"]
    org_name = org["name"]
    org_name = org["name"].strip()

    # Folder stays real org name
    org_dir = os.path.join(LOG_ROOT, org_name)

    # Sanitized name ONLY for txt lookup
    safe_txt_name = sanitize_org(org_name)
    txt_file = os.path.join(org_dir, f"{safe_txt_name}.txt")

    # Log file uses real org name
    log_file = os.path.join(org_dir, f"{org_name}.log")

    run_lines = []
    run_lines.append(f"=== VERIFY RUN | {datetime.now(timezone.utc).isoformat()}Z ===")

    try:
        networks = dashboard.organizations.getOrganizationNetworks(org_id)
    except:
        continue

    for network in networks:

        network_id = network["id"]
        network_name = network["name"]

        firmware_info = dashboard.networks.getNetworkFirmwareUpgrades(network_id)
        products = firmware_info.get("products", {})

        for product_type, details in products.items():

            current_version = details.get("currentVersion", {}).get("shortName")
            if not current_version:
                continue

            expected_version = get_last_scheduled_version(
                txt_file,
                org_name,
                network_name,
                product_type
            )

            if not expected_version:
                skipped.append(f"{org_name} | {network_name} | {product_type} | No schedule found")
                continue

            if current_version == expected_version:
                status = "SUCCESS"
                success.append(f"{org_name} | {network_name} | {product_type} | {current_version}")
            else:
                status = "UNSUCCESSFUL"
                fail.append(
                    f"{org_name} | {network_name} | {product_type} | Current={current_version} | Expected={expected_version}"
                )

            run_lines.append(
                f"VERIFY|{org_name}|{network_name}|{product_type}|Current={current_version}|Expected={expected_version}|Status={status}"
            )

    run_lines.append("=== VERIFY END ===")
    prepend_log(log_file, "\n".join(run_lines))

# ==========================================================
# TEAMS OUTPUT
# ==========================================================

if success or fail:

    msg = "## Meraki Firmware Verification\n\n"

    if success:
        msg += "**SUCCESSFUL**\n"
        for s in sorted(success):
            msg += f"- {s}\n"
        msg += "\n"

    if fail:
        msg += "**UNSUCCESSFUL - Please Check**\n"
        for f in sorted(fail):
            msg += f"- {f}\n"
        msg += "\n"

    send_teams_message(msg)

print("Meraki monthly firmware verification complete.")