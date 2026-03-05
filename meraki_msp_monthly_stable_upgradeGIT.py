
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
import pytz
import requests
from datetime import datetime, timedelta
from dateutil.relativedelta import relativedelta
from datetime import timezone

# ==========================================================
# USER PROFILE: setx MERAKI_TEAMS_WEBHOOK "<WEBHOOK_URL>"
# CHECK IT AFTER RESTARTING SHELL: echo $env:MERAKI_TEAMS_WEBHOOK
# MACHINE PROFILE: THIS ONE IS FOR SERVER_REBOOT_WEBHOOK "<WEBHOOK_URL>"
# CHECK IT AFTER RESTARTING SHELL: [System.Environment]::GetEnvironmentVariable("MERAKI_TEAMS_WEBHOOK","Machine")
# ==========================================================

# ==========================================================
# CONFIG
# ==========================================================

TARGET_RELEASE_TYPE = "stable"
MAINTENANCE_HOUR_LOCAL = 1
LOG_ROOT = r"C:\LOGS\Meraki"
EASTERN_FALLBACK = "America/New_York"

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
# UTILITY
# ==========================================================

def last_saturday_1am(year, month, tz_name):
    tz = pytz.timezone(tz_name)
    first_day_next = datetime(year, month, 1) + relativedelta(months=1)
    last_day = first_day_next - timedelta(days=1)
    while last_day.weekday() != 5:
        last_day -= timedelta(days=1)
    local_dt = tz.localize(datetime(last_day.year, last_day.month, last_day.day, MAINTENANCE_HOUR_LOCAL, 0, 0))
    return local_dt.astimezone(pytz.utc).isoformat()

def send_teams_message(text):
    if not TEAMS_WEBHOOK:
        return
    try:
        requests.post(TEAMS_WEBHOOK, json={"text": text}, timeout=10)
    except:
        pass

def prepend_log(file_path, block):
    old = ""
    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as f:
            old = f.read()
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(block + "\n" + old)

def get_last_scheduled_version(log_file, org_name, network_name, product_type):

    if not os.path.exists(log_file):
        return None

    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("SCHEDULED|"):
                parts = line.strip().split("|")
                if len(parts) < 7:
                    continue
                if parts[1] == org_name and parts[2] == network_name and parts[3] == product_type:
                    for segment in parts:
                        if segment.startswith("To="):
                            return segment.replace("To=", "").strip()
    return None

# ==========================================================
# EXECUTION
# ==========================================================

now = datetime.now(timezone.utc)
current_year = now.year
current_month = now.month

previous_month_dt = now - relativedelta(months=1)
previous_year = previous_month_dt.year
previous_month = previous_month_dt.month

verify_success = set()
verify_fail = []
verify_cannot = []

schedule_orgs = set()
schedule_no_action = set()
schedule_cannot = set()

orgs = dashboard.organizations.getOrganizations()

for org in orgs:

    org_id = org["id"]

    org_name = org["name"].strip()

    # Folder must match actual org folder name
    org_dir = os.path.join(LOG_ROOT, org_name)

    if not os.path.isdir(org_dir):
        continue  # do NOT create new folders silently

    # Sanitized name ONLY for txt filename
    safe_txt_name = re.sub(r",", "", org_name)
    safe_txt_name = re.sub(r"(?i)\bLLC\b", "", safe_txt_name)
    safe_txt_name = re.sub(r"\s+", "_", safe_txt_name)
    safe_txt_name = re.sub(r"_+$", "", safe_txt_name)

    log_file = os.path.join(org_dir, f"{safe_txt_name}.txt")

    run_block_lines = []
    run_block_lines.append(f"=== RUN START | {datetime.now(timezone.utc).isoformat()}Z ===")

    try:
        networks = dashboard.organizations.getOrganizationNetworks(org_id)
    except meraki.exceptions.APIError as e:
        if "licensed Meraki devices only" in str(e):
            run_block_lines.append(
                f"ORG_SKIPPED|{org_name}|Reason=UnlicensedOrganization"
            )
            prepend_log(log_file, "\n".join(run_block_lines))
            continue
        else:
            raise

    for network in networks:

        network_id = network["id"]
        network_name = network["name"]

        net_info = dashboard.networks.getNetwork(network_id)
        network_tz = net_info.get("timeZone") or EASTERN_FALLBACK

        verify_window_utc = last_saturday_1am(previous_year, previous_month, network_tz)
        schedule_window_utc = last_saturday_1am(current_year, current_month, network_tz)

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
                run_block_lines.append(
                    f"CANNOT_UPGRADE|{org_name}|{network_name}|{product_type}|Reason=NoStableRelease"
                )
                verify_cannot.append(
                    f"{org_name} | {network_name} | {product_type} | Reason=NoStableRelease"
                )
                schedule_cannot.add(org_name)
                continue

            latest = stable_versions[0]
            latest_id = latest["id"]
            latest_name = latest["shortName"]

            # ===============================
            # VERIFY PREVIOUS MONTH
            # ===============================

            expected_version = get_last_scheduled_version(
                log_file,
                org_name,
                network_name,
                product_type
            )

            if expected_version:

                if current_version == expected_version:
                    run_block_lines.append(
                        f"VERIFY_RESULT|{org_name}|{network_name}|{product_type}|Status=SUCCESS|Current={current_version}|Expected={expected_version}"
                    )
                    verify_success.add(org_name)
                else:
                    run_block_lines.append(
                        f"VERIFY_RESULT|{org_name}|{network_name}|{product_type}|Status=UNSUCCESSFUL|Current={current_version}|Expected={expected_version}"
                    )
                    verify_fail.append(
                        f"{org_name} | {network_name} | {product_type} | Current={current_version} | Expected={expected_version}"
                    )
            else:
                run_block_lines.append(
                    f"VERIFY_RESULT|{org_name}|{network_name}|{product_type}|Status=SKIPPED|Reason=NoPriorSchedule"
                )

            # ===============================
            # SCHEDULE CURRENT MONTH
            # ===============================

            if current_version == latest_name:
                run_block_lines.append(
                    f"COMPLIANT|{org_name}|{network_name}|{product_type}|Version={current_version}"
                )
                schedule_no_action.add(org_name)
                continue

            run_block_lines.append(
                f"SCHEDULE_TARGET|{org_name}|{network_name}|{product_type}|From={current_version}|To={latest_name}|LocalTZ={network_tz}|WindowUTC={schedule_window_utc}"
            )

            try:
                next_upgrade_payload = {
                    "time": schedule_window_utc,
                    "toVersion": {"id": latest_id}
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

                run_block_lines.append(
                    f"SCHEDULED|{org_name}|{network_name}|{product_type}|From={current_version}|To={latest_name}|LocalTZ={network_tz}|WindowUTC={schedule_window_utc}"
                )

                schedule_orgs.add(org_name)

            except Exception:
                run_block_lines.append(
                    f"SCHEDULE_ERROR|{org_name}|{network_name}|{product_type}|WindowUTC={schedule_window_utc}"
                )
                schedule_cannot.add(org_name)

    run_block_lines.append("=== RUN END ===")
    prepend_log(log_file, "\n".join(run_block_lines))


# ==========================================================
# TEAMS MESSAGES
# ==========================================================

if verify_success or verify_fail or verify_cannot:

    msg = "## Meraki Firmware Verification Results\n\n"

    if verify_success:
        msg += "**SUCCESSFUL (Org-Level)**\n"
        for org in sorted(verify_success):
            msg += f"- {org}\n"
        msg += "\n"

    if verify_fail:
        msg += "**UNSUCCESSFUL (Device-Level Detail)**\n"
        for entry in sorted(verify_fail):
            msg += f"- {entry}\n"
        msg += "\n"

    if verify_cannot:
        msg += "**CANNOT UPGRADE**\n"
        for entry in sorted(verify_cannot):
            msg += f"- {entry}\n"

    send_teams_message(msg)


if schedule_orgs or schedule_no_action or schedule_cannot:

    msg = "## Meraki Firmware Updates Scheduled\n\n"

    if schedule_orgs:
        msg += "**SCHEDULED**\n"
        for org in sorted(schedule_orgs):
            msg += f"- {org}\n"
        msg += "\n"

    if schedule_no_action:
        msg += "**NO ACTION REQUIRED**\n"
        for org in sorted(schedule_no_action):
            msg += f"- {org}\n"
        msg += "\n"

    if schedule_cannot:
        msg += "**CANNOT UPGRADE**\n"
        for org in sorted(schedule_cannot):
            msg += f"- {org}\n"

    send_teams_message(msg)


print("Unified Meraki monthly firmware control run complete.")