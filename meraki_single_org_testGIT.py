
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
import logging
import re
import requests
from datetime import datetime, timedelta
import pytz
from dateutil import parser
from dateutil.relativedelta import relativedelta

# =========================
# CONFIGURATION
# =========================

TARGET_RELEASE_TYPE = "stable"
MAINTENANCE_HOUR_LOCAL = 1
EASTERN_FALLBACK = "America/New_York"

DRY_RUN = False

LOG_ROOT = r"C:\LOGS\Meraki"

API_KEY = os.environ.get("MERAKI_API_KEY")
if not API_KEY:
    raise Exception("MERAKI_API_KEY environment variable not set")
    
TEAMS_WEBHOOK = os.environ.get("MERAKI_TEAMS_WEBHOOK")

dashboard = meraki.DashboardAPI(
    API_KEY,
    suppress_logging=True,
    maximum_retries=3
)

# =========================
# LAST SATURDAY CALCULATION
# =========================

def last_saturday_1am_current_month(tz_name):
    tz = pytz.timezone(tz_name)
    now = datetime.now(tz)
    year = now.year
    month = now.month

    first_day_next = datetime(year, month, 1) + relativedelta(months=1)
    last_day = first_day_next - timedelta(days=1)

    while last_day.weekday() != 5:
        last_day -= timedelta(days=1)

    local_dt = tz.localize(datetime(
        last_day.year,
        last_day.month,
        last_day.day,
        MAINTENANCE_HOUR_LOCAL,
        0,
        0
    ))

    return local_dt, local_dt.astimezone(pytz.utc)

def is_newer_version(current, target):
    try:
        return parser.parse(target) > parser.parse(current)
    except Exception:
        return current != target

def sanitize_folder_name(name):
    return re.sub(r'[<>:"/\\|?*]', '_', name)
'''
def send_teams_message(message):
    if not TEAMS_WEBHOOK:
        return
    try:
        requests.post(TEAMS_WEBHOOK, json={"text": message}, timeout=10)
    except Exception:
        pass
'''
def send_teams_message(message):
    if not TEAMS_WEBHOOK:
        print("Webhook not set")
        return
    try:
        r = requests.post(TEAMS_WEBHOOK, json={"text": message}, timeout=10)
        print("Webhook status:", r.status_code)
        print("Webhook response:", r.text)
    except Exception as e:
        print("Webhook failed:", e)


# =========================
# SELECT ORGANIZATION
# =========================

orgs = dashboard.organizations.getOrganizations()

print("\nAvailable Organizations:")
for idx, org in enumerate(orgs):
    print(f"{idx + 1}. {org['name']}")

selection = input("\nEnter number of organization to test: ")

selected_org = orgs[int(selection) - 1]
org_id = selected_org["id"]
org_name = selected_org["name"]

# =========================
# PREPEND LOG SETUP
# =========================

safe_org_name = sanitize_folder_name(org_name)
org_log_dir = os.path.join(LOG_ROOT, safe_org_name)
os.makedirs(org_log_dir, exist_ok=True)

log_file_path = os.path.join(org_log_dir, f"{safe_org_name}.log")

run_lines = []
run_lines.append("==============================================")
run_lines.append(f"RUN START UTC: {datetime.utcnow().isoformat()}Z")
run_lines.append(f"Organization: {org_name}")
run_lines.append(f"DRY RUN MODE: {DRY_RUN}")
run_lines.append("==============================================")

print(f"\nTesting Organization: {org_name}")
print("Log file:", log_file_path)
print("DRY RUN MODE:", DRY_RUN)
scheduled_summary = []

# =========================
# PROCESS
# =========================

networks = dashboard.organizations.getOrganizationNetworks(org_id)

for network in networks:

    network_id = network["id"]
    network_name = network["name"]

    run_lines.append(f"Processing Network: {network_name}")

    net_info = dashboard.networks.getNetwork(network_id)
    network_tz = net_info.get("timeZone") or EASTERN_FALLBACK

    local_dt, utc_dt = last_saturday_1am_current_month(network_tz)

    firmware_info = dashboard.networks.getNetworkFirmwareUpgrades(network_id)
    products = firmware_info.get("products", {})

    for product_type, details in products.items():

        current_version = details.get("currentVersion", {}).get("shortName")
        available_versions = details.get("availableVersions", [])

        if not current_version:
            continue

        stable_versions = [
            v for v in available_versions
            if v.get("releaseType") == TARGET_RELEASE_TYPE
        ]

        if not stable_versions:
            run_lines.append(
                f"CANNOT_UPGRADE|{org_name}|{network_name}|{product_type}|Reason=NoStableRelease"
            )
            continue

        latest_stable_id = stable_versions[0]["id"]
        latest_stable_name = stable_versions[0]["shortName"]

        if current_version == latest_stable_name:
            run_lines.append(
                f"COMPLIANT|{org_name}|{network_name}|{product_type}|Version={current_version}"
            )
            continue

        if not is_newer_version(current_version, latest_stable_name):
            run_lines.append(
                f"COMPLIANT|{org_name}|{network_name}|{product_type}|Version={current_version}"
            )
            continue

        run_lines.append(
            f"SCHEDULE_TARGET|{org_name}|{network_name}|{product_type}|From={current_version}|To={latest_stable_name}|LocalTZ={network_tz}|WindowUTC={utc_dt.isoformat()}"
        )

        if not DRY_RUN:

            next_upgrade_payload = {
                "time": utc_dt.isoformat(),
                "toVersion": {"id": latest_stable_id}
            }

            if product_type == "switch":
                next_upgrade_payload["upgradeStrategy"] = "minimizeDowntime"

            dashboard.networks.updateNetworkFirmwareUpgrades(
                network_id,
                products={
                    product_type: {
                        "nextUpgrade": next_upgrade_payload
                    }
                }
            )

            run_lines.append(
                f"SCHEDULED|{org_name}|{network_name}|{product_type}|From={current_version}|To={latest_stable_name}|LocalTZ={network_tz}|WindowUTC={utc_dt.isoformat()}"
            )

            scheduled_summary.append(
                f"{network_name} | {product_type} | {current_version} -> {latest_stable_name}"
            )

run_lines.append("RUN END")
run_lines.append("")

# =========================
# PREPEND WRITE
# =========================

old_content = ""
if os.path.exists(log_file_path):
    with open(log_file_path, "r", encoding="utf-8") as f:
        old_content = f.read()

with open(log_file_path, "w", encoding="utf-8") as f:
    f.write("\n".join(run_lines) + "\n" + old_content)

print("\nSingle organization test completed.")
print("Log has been prepended successfully.")

if scheduled_summary and not DRY_RUN:
    msg = "## Meraki Firmware Scheduling\n\n"
    msg += f"**Organization:** {org_name}\n\n"
    msg += "---\n\n"
    msg += "**Scheduled Updates**\n\n"

    for item in scheduled_summary:
        msg += f"- {item}\n"
    send_teams_message(msg)