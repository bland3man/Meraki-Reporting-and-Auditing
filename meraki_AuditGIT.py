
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
import json
import re
import copy
import argparse
import shutil
import requests
from datetime import datetime
from hashlib import sha256
from dateutil import parser as dtparser

# =============================================================================
# ARGUMENTS
# =============================================================================

parser = argparse.ArgumentParser()
parser.add_argument("--reset-baseline", action="store_true")
args = parser.parse_args()

# =============================================================================
# CONFIG / CONSTANTS
# =============================================================================

LOG_ROOT  = r"C:\LOGS\Meraki"
BASE_URL  = "<WEBHOOK_URL>"
API_KEY   = os.environ.get("MERAKI_API_KEY")

if not API_KEY:
    raise Exception("MERAKI_API_KEY environment variable not set")

HEADERS = {
    "X-Cisco-Meraki-API-Key": API_KEY,
    "Accept": "application/json"
}

dashboard = meraki.DashboardAPI(
    API_KEY,
    suppress_logging=True,
    maximum_retries=3
)

# =============================================================================
# HELPERS - GENERAL
# =============================================================================

def sanitize(name):
    """Strip characters that are illegal in Windows file/folder names."""
    return re.sub(r'[<>:"/\\|?*]', '_', name).strip().rstrip(".")

def ensure_dir(path):
    os.makedirs(path, exist_ok=True)

def current_quarter():
    return f"Q{((datetime.now().month - 1) // 3) + 1}"

# =============================================================================
# HELPERS - REST / PAGINATION
# =============================================================================

def paginated_get(url, params=None):
    """
    GET a Meraki REST endpoint, following Link-header pagination.
    Returns:
      - list  if the endpoint returns a list (possibly multi-page)
      - dict  if the endpoint returns a single object
      - None  on 400 / 404 (endpoint not supported for this product type)
    Raises for all other non-2xx responses.
    """
    results   = []
    next_url  = url
    first     = True

    while next_url:
        r = requests.get(
            next_url,
            headers=HEADERS,
            params=params if first else None
        )
        first = False

        if r.status_code in [400, 404]:
            return None

        r.raise_for_status()
        data = r.json()

        if isinstance(data, list):
            results.extend(data)
        else:
            return data                      # single-object response - return immediately

        link = r.headers.get("Link", "")
        if 'rel="next"' in link:
            next_url = link.split("<")[1].split(">")[0]
        else:
            next_url = None

    return results

# =============================================================================
# HELPERS - DRIFT / BASELINE
# =============================================================================

def normalize_for_hash(snapshot):
    """Remove volatile / computed keys before hashing so they don't cause false drift."""
    clean = copy.deepcopy(snapshot)
    for k in ["timestamp", "score", "drift", "findings"]:
        clean.pop(k, None)
    return clean

def calculate_hash(snapshot):
    return sha256(
        json.dumps(normalize_for_hash(snapshot), sort_keys=True).encode()
    ).hexdigest()

def detect_drift(old, new):
    if not old:
        return ["Initial baseline created."]
    if calculate_hash(old) == calculate_hash(new):
        return ["No configuration drift detected."]
    return ["Configuration drift detected."]

# =============================================================================
# HELPERS - CONTROLS COLLECTION (grouped by product type)
# =============================================================================

def collect_appliance_controls(nid, controls):
    """
    Collect all MX / Appliance security and network controls for a given network.
    Uses the SDK for structured objects and REST for endpoints not in the SDK.
    Populates the supplied `controls` dict in-place.
    """
    # --- SDK: Security ---
    try:
        controls["ids"]            = dashboard.appliance.getNetworkApplianceSecurityIntrusion(nid)
        controls["amp"]            = dashboard.appliance.getNetworkApplianceSecurityMalware(nid)
    except Exception:
        pass

    # --- REST: Security Settings (IDS detail, AMP file types, safe search, Threat Grid) ---
    controls["security_settings"] = paginated_get(
        f"{BASE_URL}/networks/{nid}/appliance/security/settings"
    )

    # --- SDK: Firewall ---
    try:
        controls["l3_firewall"]    = dashboard.appliance.getNetworkApplianceFirewallL3FirewallRules(nid)
        controls["l7_firewall"]    = dashboard.appliance.getNetworkApplianceFirewallL7FirewallRules(nid)
    except Exception:
        pass

    # --- SDK: Traffic & Content ---
    try:
        controls["traffic_shaping"]    = dashboard.appliance.getNetworkApplianceTrafficShaping(nid)
        controls["content_filtering"]  = dashboard.appliance.getNetworkApplianceContentFiltering(nid)
    except Exception:
        pass

    # --- SDK: VLANs ---
    try:
        controls["vlans"]          = dashboard.appliance.getNetworkApplianceVlans(nid)
    except Exception:
        pass

    # --- SDK: VLAN Detail + DHCP Audit (per VLAN) ---
    try:
        vlans = controls.get("vlans", []) or []
        for v in vlans:
            vid = v.get("id")
            vlan_detail = dashboard.appliance.getNetworkApplianceVlan(nid, vid)
            if "vlan_details" not in controls:
                controls["vlan_details"] = []
            controls["vlan_details"].append(vlan_detail)
    except Exception:
        pass

    # --- REST: Single LAN (VLANs disabled - DHCP lives here instead) ---
    controls["single_lan"] = paginated_get(f"{BASE_URL}/networks/{nid}/appliance/singleLan")

    # --- SDK: VPN ---
    try:
        controls["vpn_site_to_site"] = dashboard.appliance.getNetworkApplianceVpnSiteToSiteVpn(nid)
        controls["client_vpn"]       = dashboard.appliance.getNetworkApplianceClientVpn(nid)
    except Exception:
        pass

    # --- REST: VPN Extended ---
    controls["vpn_users"]          = paginated_get(f"{BASE_URL}/networks/{nid}/appliance/vpn/clients")
    controls["site_to_site_vpn"]   = paginated_get(f"{BASE_URL}/networks/{nid}/appliance/vpn/siteToSiteVpn")
    controls["vpn_firewall_rules"] = paginated_get(f"{BASE_URL}/networks/{nid}/appliance/vpn/firewallRules")

    # --- REST: Uplinks & Redundancy ---
    controls["uplinks"]            = paginated_get(f"{BASE_URL}/networks/{nid}/appliance/uplinks/settings")
    controls["warm_spare"]         = paginated_get(f"{BASE_URL}/networks/{nid}/appliance/warmSpare")

    # --- REST: Ports ---
    controls["ports"]              = paginated_get(f"{BASE_URL}/networks/{nid}/appliance/ports")

    # --- REST: SNMP ---
    controls["snmp"]               = paginated_get(f"{BASE_URL}/networks/{nid}/snmp")

    # --- REST: Syslog Servers ---
    controls["syslog_servers"]     = paginated_get(f"{BASE_URL}/networks/{nid}/syslogServers")

    # --- REST: Traffic Analysis ---
    controls["traffic_analysis"]   = paginated_get(f"{BASE_URL}/networks/{nid}/trafficAnalysis")


def collect_wireless_controls(nid, controls):
    """
    Collect all MR / Wireless controls for a given network.
    PSKs are stripped before storage.
    Populates the supplied `controls` dict in-place.
    """
    # --- SDK: SSIDs (PSK redacted) ---
    try:
        ssids = dashboard.wireless.getNetworkWirelessSsids(nid)
        for s in ssids:
            s.pop("psk", None)
        controls["ssids"] = ssids
    except Exception:
        pass

    # --- Per-SSID Extended Detail ---
    try:
        ssid_details = []

        for s in controls.get("ssids", []):
            number = s.get("number")

            detail = {
                "number": number,
                "l3_firewall": paginated_get(
                    f"{BASE_URL}/networks/{nid}/wireless/ssids/{number}/firewall/l3FirewallRules"
                ),
                "l7_firewall": paginated_get(
                    f"{BASE_URL}/networks/{nid}/wireless/ssids/{number}/firewall/l7FirewallRules"
                ),
                "splash_settings": paginated_get(
                    f"{BASE_URL}/networks/{nid}/wireless/ssids/{number}/splash/settings"
                ),
                "traffic_shaping": paginated_get(
                    f"{BASE_URL}/networks/{nid}/wireless/ssids/{number}/trafficShaping/rules"
                ),
                "identity_psks": paginated_get(
                    f"{BASE_URL}/networks/{nid}/wireless/ssids/{number}/identityPsks"
                ),
                "bonjour_forwarding": paginated_get(
                    f"{BASE_URL}/networks/{nid}/wireless/ssids/{number}/bonjourForwarding"
                )
            }

            ssid_details.append(detail)

        controls["ssid_details"] = ssid_details

    except Exception:
        pass

    # --- REST: RF Profiles (with full band/channel/power detail) ---
    rf_raw = paginated_get(f"{BASE_URL}/networks/{nid}/wireless/rfProfiles")
    controls["rf_profiles"] = rf_raw

    if isinstance(rf_raw, list):
        rf_details = []
        for rf in rf_raw:
            rf_details.append({
                "id":                    rf.get("id"),
                "name":                  rf.get("name"),
                "bandSelectionType":     rf.get("bandSelectionType"),
                "clientBalancingEnabled":rf.get("clientBalancingEnabled"),
                "twoFourGhz": {
                    "maxPower":          rf.get("twoFourGhzSettings", {}).get("maxPower"),
                    "minPower":          rf.get("twoFourGhzSettings", {}).get("minPower"),
                    "minBitrate":        rf.get("twoFourGhzSettings", {}).get("minBitrate"),
                    "validAutoChannels": rf.get("twoFourGhzSettings", {}).get("validAutoChannels"),
                    "axEnabled":         rf.get("twoFourGhzSettings", {}).get("axEnabled"),
                    "rxsop":             rf.get("twoFourGhzSettings", {}).get("rxsop"),
                },
                "fiveGhz": {
                    "maxPower":          rf.get("fiveGhzSettings", {}).get("maxPower"),
                    "minPower":          rf.get("fiveGhzSettings", {}).get("minPower"),
                    "minBitrate":        rf.get("fiveGhzSettings", {}).get("minBitrate"),
                    "validAutoChannels": rf.get("fiveGhzSettings", {}).get("validAutoChannels"),
                    "channelWidth":      rf.get("fiveGhzSettings", {}).get("channelWidth"),
                    "axEnabled":         rf.get("fiveGhzSettings", {}).get("axEnabled"),
                    "rxsop":             rf.get("fiveGhzSettings", {}).get("rxsop"),
                },
                "sixGhz": {
                    "maxPower":          rf.get("sixGhzSettings", {}).get("maxPower"),
                    "minPower":          rf.get("sixGhzSettings", {}).get("minPower"),
                    "minBitrate":        rf.get("sixGhzSettings", {}).get("minBitrate"),
                    "validAutoChannels": rf.get("sixGhzSettings", {}).get("validAutoChannels"),
                    "channelWidth":      rf.get("sixGhzSettings", {}).get("channelWidth"),
                    "axEnabled":         rf.get("sixGhzSettings", {}).get("axEnabled"),
                    "rxsop":             rf.get("sixGhzSettings", {}).get("rxsop"),
                },
                "transmission":      rf.get("transmission"),
                "perSsidSettings":   rf.get("perSsidSettings"),
            })
        controls["rf_profile_details"] = rf_details

    # --- REST: Wireless Global Settings ---
    controls["wireless_settings"]  = paginated_get(f"{BASE_URL}/networks/{nid}/wireless/settings")

    # --- REST: Bluetooth ---
    controls["bluetooth"]          = paginated_get(f"{BASE_URL}/networks/{nid}/wireless/bluetooth/settings")

    # --- REST: Air Marshal / Rogue AP Detection ---
    controls["rogue_ssids"]        = paginated_get(f"{BASE_URL}/networks/{nid}/wireless/airMarshal")


def collect_switch_controls(nid, controls):
    """
    Collect all MS / Switch controls for a given network.
    Populates the supplied `controls` dict in-place.
    """
    # --- REST: Ports ---
    controls["switch_ports"]           = paginated_get(f"{BASE_URL}/networks/{nid}/switch/ports")

    # --- REST: Spanning Tree (STP) ---
    controls["switch_stp"]             = paginated_get(f"{BASE_URL}/networks/{nid}/switch/stp")

    # --- REST: QoS ---
    controls["switch_qos"]             = paginated_get(f"{BASE_URL}/networks/{nid}/switch/qosRules")

    # --- REST: Access Policies (802.1X / MAB) ---
    controls["switch_access_policies"] = paginated_get(f"{BASE_URL}/networks/{nid}/switch/accessPolicies")


# =============================================================================
# MAIN
# =============================================================================

orgs = dashboard.organizations.getOrganizations()

for org in orgs:

    org_id   = org["id"]
    org_name = org["name"]
    safe_org = sanitize(org_name)

    # ------------------------------------------------------------------
    # Directory layout
    # ------------------------------------------------------------------

    root         = os.path.join(LOG_ROOT, safe_org, "Governance")
    baseline_dir = os.path.join(root, "BASELINE")
    quarterly_dir = os.path.join(
        root, "QUARTERLY",
        datetime.now().strftime("%Y"),
        current_quarter()
    )

    ensure_dir(root)

    baseline_file = os.path.join(baseline_dir, "governance_baseline.json")

    if args.reset_baseline and os.path.exists(baseline_dir):
        shutil.rmtree(baseline_dir)

    baseline_exists = os.path.exists(baseline_file)
    timestamp       = datetime.now().strftime("%Y-%m-%d_%H%M%S")

    if not baseline_exists:
        ensure_dir(baseline_dir)
        json_file = baseline_file
        md_file   = os.path.join(baseline_dir, "governance_baseline.md")
        run_type  = "BASELINE"
    else:
        ensure_dir(quarterly_dir)
        json_file = os.path.join(quarterly_dir, f"governance_{timestamp}.json")
        md_file   = os.path.join(quarterly_dir, f"governance_{timestamp}.md")
        run_type  = "QUARTERLY"

    # ------------------------------------------------------------------
    # Snapshot skeleton
    # ------------------------------------------------------------------

    snapshot = {
        "organization": org_name,
        "timestamp":    timestamp,
        "licensing":    {},
        "networks":     []
    }

    # ------------------------------------------------------------------
    # Organization-level controls (REST)
    # ------------------------------------------------------------------

    try:
        snapshot["organizationAdmins"]        = paginated_get(f"{BASE_URL}/organizations/{org_id}/admins")
        snapshot["organizationLoginSecurity"] = paginated_get(f"{BASE_URL}/organizations/{org_id}/loginSecurity")

        # --- Derived: MFA enforcement flag ---
        _login_sec = snapshot.get("organizationLoginSecurity") or {}
        snapshot["admin_mfa_enforced"] = bool(_login_sec.get("enforceTwoFactorAuth", False))
        snapshot["samlRoles"]                 = paginated_get(f"{BASE_URL}/organizations/{org_id}/samlRoles")
        snapshot["apiRequests"]               = paginated_get(f"{BASE_URL}/organizations/{org_id}/apiRequests")
        snapshot["inventoryDevices"] = paginated_get(f"{BASE_URL}/organizations/{org_id}/inventory/devices")
        snapshot["devices"]          = paginated_get(f"{BASE_URL}/organizations/{org_id}/devices")
        # --- Org-Level WAN / VPN Live Status ---
        snapshot["org_uplink_statuses"] = paginated_get(
            f"{BASE_URL}/organizations/{org_id}/appliance/uplink/statuses"
        )

        _vpn_statuses_raw = paginated_get(
            f"{BASE_URL}/organizations/{org_id}/appliance/vpn/statuses"
        )
        snapshot["org_vpn_statuses"] = (
            _vpn_statuses_raw if isinstance(_vpn_statuses_raw, list)
            else (_vpn_statuses_raw or {}).get("items", [])
            if isinstance(_vpn_statuses_raw, dict)
            else []
        )

        _third_party_raw = paginated_get(
            f"{BASE_URL}/organizations/{org_id}/appliance/vpn/thirdPartyVPNPeers"
        )
        snapshot["org_third_party_vpn_peers"] = (
            _third_party_raw.get("peers", [])
            if isinstance(_third_party_raw, dict)
            else _third_party_raw or []
        )

    except requests.exceptions.HTTPError:
        # Unlicensed or inaccessible org
        snapshot["drift"] = ["Org inaccessible, unlicensed, or insufficient API permissions."]

        ensure_dir(baseline_dir if not baseline_exists else quarterly_dir)

        with open(json_file, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, indent=4, ensure_ascii=False)

        print(f"[SKIPPED] {org_name} - Unlicensed or Forbidden (403)")
        continue

    # ------------------------------------------------------------------
    # Licensing (REST - authoritative, covers both co-term and per-device)
    # ------------------------------------------------------------------

    try:
        overview   = paginated_get(f"{BASE_URL}/organizations/{org_id}/licenses/overview")

        coterm     = paginated_get(
            f"{BASE_URL}/organizations/{org_id}/licensing/coterm/licenses",
            params={"perPage": 1000, "invalidated": "true", "expired": "true"}
        )

        per_device = paginated_get(f"{BASE_URL}/organizations/{org_id}/licenses")

        snapshot["licensing"] = {
            "overview":         overview,
            "cotermLicenses":   coterm,
            "perDeviceLicenses":per_device
        }

    except Exception as e:
        snapshot["licensing"] = {"error": str(e)}

    # ------------------------------------------------------------------
    # Networks
    # ------------------------------------------------------------------

    try:
        networks = dashboard.organizations.getOrganizationNetworks(org_id)
    except Exception:
        snapshot["drift"] = ["Org inaccessible or unlicensed."]
        with open(json_file, "w") as f:
            json.dump(snapshot, f, indent=4)
        continue

    for net in networks:

        nid      = net["id"]
        nname    = net["name"]
        products = net.get("productTypes", [])

        controls = {}

        # Dispatch to per-product collectors
        if "appliance" in products:
            collect_appliance_controls(nid, controls)

        if "wireless" in products:
            collect_wireless_controls(nid, controls)

        if "switch" in products:
            collect_switch_controls(nid, controls)

        snapshot["networks"].append({
            "network_name": nname,
            "network_id":   nid,
            "tags":         net.get("tags"),
            "timeZone":     net.get("timeZone"),
            "products":     products,
            "controls":     controls
        })

    # ------------------------------------------------------------------
    # Drift detection
    # ------------------------------------------------------------------

    if baseline_exists:
        with open(baseline_file, "r") as f:
            old = json.load(f)
        snapshot["drift"] = detect_drift(old, snapshot)
    else:
        snapshot["drift"] = ["Initial baseline created."]

    # ------------------------------------------------------------------
    # Write JSON
    # ------------------------------------------------------------------

    with open(json_file, "w") as f:
        json.dump(snapshot, f, indent=4)

    # ------------------------------------------------------------------
    # Markdown Summary
    # ------------------------------------------------------------------

    with open(md_file, "w", encoding="utf-8") as f:

        f.write("# Meraki MSP Governance Report\n\n")
        f.write(f"Organization: {org_name}\n")
        f.write(f"Run Type: {run_type}\n\n")

        # ---- Admin MFA Status (Critical - surface early) -------------

        mfa = snapshot.get("admin_mfa_enforced")
        mfa_label = "ENFORCED" if mfa else "NOT ENFORCED"
        f.write(f"## Admin MFA Status: {mfa_label}\n\n")

        # ---- Licensing -----------------------------------------------

        lic = snapshot.get("licensing", {})

        if lic:
            f.write("## Licensing\n")

            if lic.get("error"):
                f.write(f"- Licensing Error: {lic.get('error')}\n\n")

            else:
                overview = lic.get("overview") or {}
                model    = overview.get("licenseManagementModel") or overview.get("status", "UNKNOWN")

                # --- Per-Device ---
                per_device = lic.get("perDeviceLicenses") or []
                if per_device:
                    f.write("Model: Per-Device\n\n")
                    for l in per_device:
                        f.write(
                            f"- Type: {l.get('licenseType')} | "
                            f"Activated: {l.get('activationDate')} | "
                            f"Expires: {l.get('expirationDate')} | "
                            f"State: {l.get('state')} | "
                            f"Days Remaining: {l.get('daysRemaining')}\n"
                        )
                    f.write("\n")

                # --- Co-Term ---
                coterm = lic.get("cotermLicenses") or []
                if coterm:
                    f.write("Model: Co-Term\n\n")
                    claimed_dates = []
                    started_dates = []
                    for l in coterm:
                        claimed = l.get("claimedAt")
                        started = l.get("startedAt")
                        if claimed:
                            try:
                                claimed_dates.append(dtparser.parse(claimed))
                            except Exception:
                                pass
                        if started:
                            try:
                                started_dates.append(dtparser.parse(started))
                            except Exception:
                                pass

                        counts_summary = ", ".join(
                            f"{c.get('model')} x{c.get('count')}"
                            for c in (l.get("counts") or [])
                        ) or "N/A"

                        editions_summary = ", ".join(
                            f"{e.get('edition')} ({e.get('productType')})"
                            for e in (l.get("editions") or [])
                        ) or "N/A"

                        f.write(
                            f"- Key: {l.get('key')} | "
                            f"Mode: {l.get('mode')} | "
                            f"Started: {started} | "
                            f"Claimed: {claimed} | "
                            f"Expires: {l.get('expirationDate')} | "
                            f"Invalidated: {l.get('invalidated')} | "
                            f"Expired: {l.get('expired')} | "
                            f"Covers: {counts_summary} | "
                            f"Editions: {editions_summary}\n"
                        )

                    if started_dates:
                        earliest_started = min(started_dates).strftime("%Y-%m-%d")
                        f.write(f"\nLicense Period Started (Earliest): {earliest_started}\n")
                    if claimed_dates:
                        earliest_claimed = min(claimed_dates).strftime("%Y-%m-%d")
                        f.write(f"Licensed Since (Earliest Claim): {earliest_claimed}\n")
                    f.write("\n")

                # --- Overview summary (both models) ---
                if overview:
                    exp    = overview.get("expirationDate",      "N/A")
                    days   = overview.get("daysRemaining",        "N/A")
                    lic_d  = overview.get("licensedDeviceCounts", "N/A")
                    sys_d  = overview.get("systemDeviceCounts",   "N/A")
                    status = overview.get("status",               "N/A")
                    f.write(
                        f"Overview - Status: {status} | "
                        f"Expiration: {exp} | "
                        f"Days Remaining: {days} | "
                        f"Licensed Devices: {lic_d} | "
                        f"System Devices: {sys_d}\n\n"
                    )

        # ---- Org-Level WAN / VPN Status ------------------------------

        if snapshot.get("org_uplink_statuses"):
            f.write("## Organization WAN Uplink Status\n")
            for device in snapshot["org_uplink_statuses"]:
                serial = device.get("serial")
                model  = device.get("model")
                for uplink in device.get("uplinks", []):
                    f.write(
                        f"- Serial: {serial} | "
                        f"Model: {model} | "
                        f"Interface: {uplink.get('interface')} | "
                        f"Status: {uplink.get('status')} | "
                        f"IP: {uplink.get('ip')} | "
                        f"Gateway: {uplink.get('gateway')} | "
                        f"DNS: {uplink.get('dns')} | "
                        f"Provider: {uplink.get('provider')} | "
                        f"Signal (if cellular): {uplink.get('signalStat')}\n"
                    )
            f.write("\n")

        if snapshot.get("org_vpn_statuses"):
            f.write("## Organization VPN Tunnel Status\n")
            for vpn in snapshot["org_vpn_statuses"]:
                f.write(
                    f"- Network: {vpn.get('networkId')} | "
                    f"Peer: {vpn.get('peer')} | "
                    f"Status: {vpn.get('status')}\n"
                )
            f.write("\n")

        if snapshot.get("org_third_party_vpn_peers"):
            f.write("## Third Party VPN Peers\n")
            for peer in snapshot["org_third_party_vpn_peers"]:
                f.write(
                    f"- Name: {peer.get('name')} | "
                    f"Public IP: {peer.get('publicIp')} | "
                    f"Private Subnets: {peer.get('privateSubnets')}\n"
                )
            f.write("\n")

        # ---- Inventory / Claimed Devices -----------------------------

        inventory = snapshot.get("inventoryDevices") or []
        if inventory:
            f.write("## Inventory - Claimed Devices\n")
            f.write(f"Total Claimed Devices: {len(inventory)}\n\n")
            sorted_inv = sorted(
                inventory,
                key=lambda d: d.get("claimedAt") or "",
            )
            for device in sorted_inv:
                f.write(
                    f"- Serial: {device.get('serial')} | "
                    f"Model: {device.get('model')} | "
                    f"Name: {device.get('name')} | "
                    f"Network: {device.get('networkId')} | "
                    f"Claimed: {device.get('claimedAt')} | "
                    f"Order: {device.get('orderNumber')} | "
                    f"Tags: {device.get('tags')}\n"
                )
            f.write("\n")

        # ---- Device Firmware Versions --------------------------------

        devices = snapshot.get("devices") or []
        if devices:
            f.write("## Device Firmware Versions\n")
            f.write(f"Total Devices: {len(devices)}\n\n")
            for d in sorted(devices, key=lambda x: x.get("networkId") or ""):
                f.write(
                    f"- Serial: {d.get('serial')} | "
                    f"Model: {d.get('model')} | "
                    f"Name: {d.get('name')} | "
                    f"Network: {d.get('networkId')} | "
                    f"Firmware: {d.get('firmware')} | "
                    f"LAN IP: {d.get('lanIp')} | "
                    f"Tags: {d.get('tags')}\n"
                )
            f.write("\n")

        # ---- Networks ------------------------------------------------

        for net in snapshot["networks"]:

            # Network header now includes metadata
            f.write(f"## Network: {net['network_name']}\n")
            f.write(f"Network ID: {net.get('network_id')}\n")
            f.write(f"Tags: {net.get('tags')}\n")
            f.write(f"Timezone: {net.get('timeZone')}\n")
            f.write(f"Products: {', '.join(net['products'])}\n\n")

            c = net["controls"]

            # ---- Threat Protection -----------------------------------

            ids = c.get("ids") or {}
            amp = c.get("amp") or {}

            f.write("### Threat Protection\n")
            f.write(f"- IDS Mode: {ids.get('mode')}\n")
            f.write(f"- IDS Ruleset: {ids.get('idsRulesets')}\n")
            f.write(f"- AMP: {amp.get('mode')}\n\n")

            if ids.get("allowlistedRules"):
                f.write("#### IDS Allowlisted Rules\n")
                for rule in ids["allowlistedRules"]:
                    f.write(f"- {rule}\n")
                f.write("\n")

            # ---- Appliance Security Settings -------------------------

            sec_settings = c.get("security_settings") or {}
            if sec_settings:
                f.write("### Appliance Security Settings\n")
                tg_key = sec_settings.get("threatgridApiKey")
                f.write(
                    f"  IDS Mode Detail: {sec_settings.get('idsMode')} | "
                    f"URL Category List Size: {sec_settings.get('urlCategoryListSize')} | "
                    f"Threat Grid: {'Configured' if tg_key else 'Not Set'}\n"
                )
                amp_file_types = sec_settings.get("ampFileTypes") or []
                if amp_file_types:
                    f.write(f"  AMP File Types Scanned: {', '.join(amp_file_types)}\n")
                f.write("\n")

            # ---- Content Filtering -----------------------------------

            cf = c.get("content_filtering", {})
            if cf:
                f.write("### Content Filtering\n")

                if cf.get("blockedUrlCategories"):
                    f.write("Blocked Categories:\n")
                    for cat in cf["blockedUrlCategories"]:
                        f.write(f"- {cat}\n")

                if cf.get("blockedUrlPatterns"):
                    f.write("Blocked URL Patterns:\n")
                    for pat in cf["blockedUrlPatterns"]:
                        f.write(f"- {pat}\n")

                if cf.get("allowedUrlPatterns"):
                    f.write("Allowed URL Patterns:\n")
                    for pat in cf["allowedUrlPatterns"]:
                        f.write(f"- {pat}\n")

                f.write("\n")

            # ---- L7 Firewall Rules -----------------------------------

            l7 = c.get("l7_firewall", {})
            if l7.get("rules"):
                f.write("### L7 Firewall Rules\n")
                for rule in l7["rules"]:
                    prefix = "[COUNTRY BLOCK] " if rule.get("type") == "country" else ""
                    f.write(
                        f"- {prefix}"
                        f"Policy: {rule.get('policy')} | "
                        f"Type: {rule.get('type')} | "
                        f"Value: {rule.get('value')}\n"
                    )
                f.write("\n")

            # ---- VLANs -----------------------------------------------

            if c.get("vlans"):
                f.write("### VLANs\n")
                for v in c["vlans"]:
                    f.write(f"- VLAN {v.get('id')} {v.get('name')} {v.get('subnet')}\n")
                f.write("\n")

            # ---- Single LAN ------------------------------------------

            if c.get("single_lan"):
                sl = c["single_lan"]
                f.write("### Single LAN Configuration\n")
                f.write(
                    f"  Subnet:          {sl.get('subnet')}\n"
                    f"  Appliance IP:    {sl.get('applianceIp')}\n"
                    f"  DHCP Mode:       {sl.get('dhcpHandling')}\n"
                    f"  Lease Time:      {sl.get('dhcpLeaseTime')}\n"
                    f"  DNS Nameservers: {sl.get('dnsNameservers')}\n"
                    f"  Boot Options:    {sl.get('dhcpBootOptionsEnabled')}\n"
                )
                reserved = sl.get("reservedIpRanges") or []
                if reserved:
                    f.write("  Reserved IP Ranges:\n")
                    for r in reserved:
                        f.write(
                            f"    - {r.get('start')} - {r.get('end')} | "
                            f"Comment: {r.get('comment')}\n"
                        )
                fixed = sl.get("fixedIpAssignments") or {}
                if fixed:
                    f.write("  Fixed IP Assignments (Static Leases):\n")
                    for mac, assignment in fixed.items():
                        f.write(
                            f"    - MAC: {mac} | "
                            f"IP: {assignment.get('ip')} | "
                            f"Name: {assignment.get('name')}\n"
                        )
                f.write("\n")

            # ---- VLAN DHCP Details -----------------------------------

            if c.get("vlan_details"):
                f.write("### VLAN DHCP Configuration\n")
                for vd in c["vlan_details"]:
                    f.write(
                        f"\nVLAN {vd.get('id')} - {vd.get('name')}\n"
                        f"  Subnet:            {vd.get('subnet')}\n"
                        f"  Appliance IP:      {vd.get('applianceIp')}\n"
                        f"  DHCP Mode:         {vd.get('dhcpHandling')}\n"
                        f"  Lease Time:        {vd.get('dhcpLeaseTime')}\n"
                        f"  DNS Nameservers:   {vd.get('dnsNameservers')}\n"
                        f"  Boot Options:      {vd.get('dhcpBootOptionsEnabled')}\n"
                    )
                    dhcp_options = vd.get("dhcpOptions") or []
                    if dhcp_options:
                        f.write("  Custom DHCP Options:\n")
                        for opt in dhcp_options:
                            f.write(
                                f"    - Code: {opt.get('code')} | "
                                f"Type: {opt.get('type')} | "
                                f"Value: {opt.get('value')}\n"
                            )
                    reserved = vd.get("reservedIpRanges") or []
                    if reserved:
                        f.write("  Reserved IP Ranges:\n")
                        for r in reserved:
                            f.write(
                                f"    - {r.get('start')} - {r.get('end')} | "
                                f"Comment: {r.get('comment')}\n"
                            )
                    fixed = vd.get("fixedIpAssignments") or {}
                    if fixed:
                        f.write("  Fixed IP Assignments (Static Leases):\n")
                        for mac, assignment in fixed.items():
                            f.write(
                                f"    - MAC: {mac} | "
                                f"IP: {assignment.get('ip')} | "
                                f"Name: {assignment.get('name')}\n"
                            )
                f.write("\n")

            # ---- SSIDs -----------------------------------------------

            if c.get("ssids"):
                f.write("### SSIDs\n")
                for s in c["ssids"]:
                    if s.get("enabled"):
                        f.write(
                            f"- [{s.get('number')}] {s.get('name')} | "
                            f"Auth: {s.get('authMode')} | "
                            f"Encryption: {s.get('wpaEncryptionMode')} | "
                            f"Band: {s.get('bandSelection')} | "
                            f"VLAN: {s.get('defaultVlanId')} | "
                            f"IP Assignment: {s.get('ipAssignmentMode')} | "
                            f"Visible: {s.get('visible')} | "
                            f"Radius: {s.get('radiusEnabled')}\n"
                        )
                f.write("\n")

            # ---- Per-SSID Extended Detail ----------------------------

            if c.get("ssid_details"):
                for detail in c["ssid_details"]:
                    n = detail.get("number")
                    f.write(f"#### SSID {n} - Extended Configuration\n")

                    l3 = detail.get("l3_firewall") or {}
                    if l3.get("rules"):
                        f.write("L3 Firewall Rules:\n")
                        for rule in l3["rules"]:
                            f.write(
                                f"- Policy: {rule.get('policy')} | "
                                f"Protocol: {rule.get('protocol')} | "
                                f"Dest: {rule.get('destCidr')} | "
                                f"Port: {rule.get('destPort')} | "
                                f"Comment: {rule.get('comment')}\n"
                            )

                    l7 = detail.get("l7_firewall") or {}
                    if l7.get("rules"):
                        f.write("L7 Firewall Rules:\n")
                        for rule in l7["rules"]:
                            f.write(
                                f"- Policy: {rule.get('policy')} | "
                                f"Type: {rule.get('type')} | "
                                f"Value: {rule.get('value')}\n"
                            )

                    splash = detail.get("splash_settings") or {}
                    if splash:
                        f.write(
                            f"Splash: {splash.get('splashPage')} | "
                            f"Redirect URL: {splash.get('redirectUrl')}\n"
                        )

                    ts = detail.get("traffic_shaping") or {}
                    if ts.get("rules"):
                        f.write("Traffic Shaping Rules:\n")
                        for rule in ts["rules"]:
                            f.write(
                                f"- Limit Up: {rule.get('perClientBandwidthLimits', {}).get('bandwidthLimits', {}).get('limitUp')} | "
                                f"Limit Down: {rule.get('perClientBandwidthLimits', {}).get('bandwidthLimits', {}).get('limitDown')}\n"
                            )

                    ipsks = detail.get("identity_psks") or []
                    if ipsks:
                        f.write("Identity PSKs:\n")
                        for ipsk in ipsks:
                            f.write(
                                f"- Name: {ipsk.get('name')} | "
                                f"Group Policy: {ipsk.get('groupPolicyId')}\n"
                            )

                    bonjour = detail.get("bonjour_forwarding") or {}
                    if bonjour.get("rules"):
                        f.write("Bonjour Forwarding:\n")
                        for rule in bonjour["rules"]:
                            f.write(
                                f"- Description: {rule.get('description')} | "
                                f"VLAN: {rule.get('vlanId')} | "
                                f"Services: {rule.get('services')}\n"
                            )

                    f.write("\n")

            # ---- RF Profile Detail -----------------------------------

            rf_details = c.get("rf_profile_details") or []
            if rf_details:
                f.write("### RF Profile Detail\n")
                for rf in rf_details:
                    f.write(
                        f"#### {rf.get('name')} "
                        f"(Band Policy: {rf.get('bandSelectionType')} | "
                        f"Client Balancing: {rf.get('clientBalancingEnabled')})\n"
                    )
                    for band_label, band_key in [
                        ("2.4 GHz", "twoFourGhz"),
                        ("5 GHz",   "fiveGhz"),
                        ("6 GHz",   "sixGhz")
                    ]:
                        band = rf.get(band_key) or {}
                        if any(v is not None for v in band.values()):
                            f.write(
                                f"  {band_label}: "
                                f"Power {band.get('minPower')}-{band.get('maxPower')} dBm | "
                                f"Min Bitrate: {band.get('minBitrate')} Mbps | "
                                f"Channels: {band.get('validAutoChannels')} | "
                                f"Channel Width: {band.get('channelWidth')} | "
                                f"Wi-Fi 6 (AX): {band.get('axEnabled')} | "
                                f"RX-SOP: {band.get('rxsop')}\n"
                            )
                    transmission = rf.get("transmission") or {}
                    if transmission:
                        f.write(f"  Transmission Enabled: {transmission.get('enabled')}\n")
                    per_ssid = rf.get("perSsidSettings") or {}
                    if per_ssid:
                        f.write("  Per-SSID Band Steering:\n")
                        for ssid_num, ssid_rf in per_ssid.items():
                            f.write(
                                f"    SSID {ssid_num}: "
                                f"Band: {ssid_rf.get('bandOperationMode')} | "
                                f"Steering Enabled: {ssid_rf.get('bandSteeringEnabled')}\n"
                            )
                    f.write("\n")

            # ---- Wireless Global Settings ----------------------------

            wireless_settings = c.get("wireless_settings") or {}
            if wireless_settings:
                f.write("### Wireless Global Settings\n")
                f.write(
                    f"  LED Enabled: {wireless_settings.get('ledLightsOn')} | "
                    f"Meshing Enabled: {wireless_settings.get('meshingEnabled')} | "
                    f"IPv6 Bridge: {wireless_settings.get('ipv6BridgeEnabled')} | "
                    f"Location Analytics: {wireless_settings.get('locationAnalyticsEnabled')} | "
                    f"Upgrade Strategy: {wireless_settings.get('upgradeStrategy')}\n\n"
                )

            # ---- Bluetooth -------------------------------------------

            bluetooth = c.get("bluetooth") or {}
            if bluetooth:
                f.write("### Bluetooth Settings\n")
                f.write(
                    f"  Scanning Enabled: {bluetooth.get('scanningEnabled')} | "
                    f"Advertising Enabled: {bluetooth.get('advertisingEnabled')} | "
                    f"UUID: {bluetooth.get('uuid')} | "
                    f"Major: {bluetooth.get('major')} | "
                    f"Minor: {bluetooth.get('minor')}\n\n"
                )

            # ---- Air Marshal / Rogue SSIDs ---------------------------

            rogues = c.get("rogue_ssids") or []
            if rogues:
                f.write("### Air Marshal - Rogue SSIDs Detected\n")
                f.write(f"Total Rogue SSIDs Observed: {len(rogues)}\n")
                for r in rogues:
                    f.write(
                        f"- SSID: {r.get('ssid')} | "
                        f"BSSID: {r.get('bssid')} | "
                        f"Channels: {r.get('channels')} | "
                        f"First Seen: {r.get('firstSeen')} | "
                        f"Last Seen: {r.get('lastSeen')} | "
                        f"WPA Auth: {r.get('wpaAuth')}\n"
                    )
                f.write("\n")
            else:
                f.write("### Air Marshal - Rogue SSIDs Detected\n")
                f.write("No rogue SSIDs observed.\n\n")

            # ---- Site-to-Site VPN ------------------------------------

            vpn = c.get("vpn_site_to_site") or {}
            if vpn:
                f.write("### Site-to-Site VPN\n")
                f.write(f"  Mode: {vpn.get('mode')}\n")
                for hub in vpn.get("hubs", []):
                    f.write(
                        f"  Hub: {hub.get('hubId')} | "
                        f"Default Route: {hub.get('useDefaultRoute')}\n"
                    )
                for subnet in vpn.get("subnets", []):
                    f.write(
                        f"  Subnet: {subnet.get('localSubnet')} | "
                        f"In VPN: {subnet.get('useVpn')}\n"
                    )
                f.write("\n")

            # ---- Client VPN ------------------------------------------

            client_vpn = c.get("client_vpn") or {}
            if client_vpn:
                f.write("### Client VPN\n")
                f.write(
                    f"  Enabled: {client_vpn.get('enabled')}\n"
                    f"  Server Subnet: {client_vpn.get('serverSubnet')}\n"
                    f"  DNS Mode: {client_vpn.get('dnsNameserversMode')}\n"
                    f"  Auth Mode: {client_vpn.get('authenticationMode')}\n"
                )
                f.write("\n")

            # ---- VPN Firewall Rules ----------------------------------

            vpn_fw = c.get("vpn_firewall_rules") or {}
            if vpn_fw.get("rules"):
                f.write("### VPN Firewall Rules\n")
                for rule in vpn_fw["rules"]:
                    f.write(
                        f"- Policy: {rule.get('policy')} | "
                        f"Protocol: {rule.get('protocol')} | "
                        f"Src: {rule.get('srcCidr')} | "
                        f"Dest: {rule.get('destCidr')} | "
                        f"Comment: {rule.get('comment')}\n"
                    )
                f.write("\n")

            # ---- Uplinks / Redundancy --------------------------------

            uplinks = c.get("uplinks") or {}
            if uplinks:
                f.write("### Uplink Settings\n")
                for iface, settings in (uplinks.get("interfaces") or {}).items():
                    f.write(
                        f"  {iface} - Enabled: {settings.get('enabled')} | "
                        f"VLAN Tagging: {settings.get('vlanTagging', {}).get('enabled')} | "
                        f"PPPoE: {settings.get('pppoe', {}).get('enabled')}\n"
                    )
                f.write("\n")

            warm_spare = c.get("warm_spare") or {}
            if warm_spare.get("enabled"):
                f.write("### Warm Spare (HA)\n")
                f.write(
                    f"  Enabled: {warm_spare.get('enabled')} | "
                    f"Spare Serial: {warm_spare.get('spareSerial')} | "
                    f"UplinkMode: {warm_spare.get('uplinkMode')}\n\n"
                )

            # ---- Appliance Ports -------------------------------------

            ports = c.get("ports") or []
            if ports:
                f.write("### Appliance Ports\n")
                for port in ports:
                    f.write(
                        f"- Port {port.get('number')} | "
                        f"Enabled: {port.get('enabled')} | "
                        f"Type: {port.get('type')} | "
                        f"VLAN: {port.get('vlan')} | "
                        f"Allowed VLANs: {port.get('allowedVlans')} | "
                        f"Access Policy: {port.get('accessPolicy')}\n"
                    )
                f.write("\n")

            # ---- SNMP ------------------------------------------------

            snmp = c.get("snmp") or {}
            if snmp:
                f.write("### SNMP\n")
                f.write(
                    f"  Access: {snmp.get('access')} | "
                    f"Community String Set: {bool(snmp.get('communityString'))} | "
                    f"V3 Enabled: {bool(snmp.get('users'))}\n\n"
                )

            # ---- Syslog Servers --------------------------------------

            syslog_raw = c.get("syslog_servers")
            if isinstance(syslog_raw, dict):
                syslog = syslog_raw.get("servers") or []
            elif isinstance(syslog_raw, list):
                syslog = syslog_raw
            else:
                syslog = []

            if syslog:
                f.write("### Syslog Servers\n")
                for srv in syslog:
                    f.write(
                        f"- Host: {srv.get('host')} | "
                        f"Port: {srv.get('port')} | "
                        f"Roles: {srv.get('roles')}\n"
                    )
                f.write("\n")
            else:
                f.write("### Syslog Servers\n")
                f.write("No syslog servers configured.\n\n")

            # ---- Traffic Analysis ------------------------------------

            ta = c.get("traffic_analysis") or {}
            if ta:
                f.write("### Traffic Analysis\n")
                f.write(f"  Mode: {ta.get('mode')}\n")
                custom = ta.get("customPieChartItems") or []
                if custom:
                    f.write("  Custom Traffic Items:\n")
                    for item in custom:
                        f.write(
                            f"    - {item.get('name')} | "
                            f"Type: {item.get('type')} | "
                            f"Value: {item.get('value')}\n"
                        )
                f.write("\n")

            # ---- Switch Ports ----------------------------------------

            switch_ports = c.get("switch_ports") or []
            if switch_ports:
                f.write("### Switch Ports\n")
                for port in switch_ports:
                    f.write(
                        f"- Port {port.get('portId')} | "
                        f"Name: {port.get('name')} | "
                        f"Enabled: {port.get('enabled')} | "
                        f"Type: {port.get('type')} | "
                        f"VLAN: {port.get('vlan')} | "
                        f"Voice VLAN: {port.get('voiceVlan')} | "
                        f"PoE: {port.get('poeEnabled')} | "
                        f"STP Guard: {port.get('stpGuard')} | "
                        f"RSTP: {port.get('rstpEnabled')}\n"
                    )
                f.write("\n")

            # ---- Switch STP ------------------------------------------

            switch_stp = c.get("switch_stp") or {}
            if switch_stp:
                f.write("### Switch STP\n")
                f.write(f"  RSTP Enabled: {switch_stp.get('rstpEnabled')}\n")
                for override in switch_stp.get("stpBridgePriority", []):
                    f.write(
                        f"  Priority: {override.get('stpPriority')} | "
                        f"Switches: {override.get('switches')} | "
                        f"Stacks: {override.get('stacks')}\n"
                    )
                f.write("\n")

            # ---- Switch QoS ------------------------------------------

            switch_qos = c.get("switch_qos") or []
            if switch_qos:
                f.write("### Switch QoS Rules\n")
                for rule in switch_qos:
                    f.write(
                        f"- VLAN: {rule.get('vlan')} | "
                        f"Protocol: {rule.get('protocol')} | "
                        f"Src Port: {rule.get('srcPort')} | "
                        f"Dst Port: {rule.get('dstPort')} | "
                        f"DSCP: {rule.get('dscp')}\n"
                    )
                f.write("\n")

            # ---- Switch Access Policies ------------------------------

            switch_access = c.get("switch_access_policies") or []
            if switch_access:
                f.write("### Switch Access Policies (802.1X / MAB)\n")
                for policy in switch_access:
                    f.write(
                        f"- Name: {policy.get('name')} | "
                        f"Auth Type: {policy.get('accessPolicyType')} | "
                        f"RADIUS: {policy.get('radiusServers')} | "
                        f"Guest VLAN: {policy.get('guestVlanId')}\n"
                    )
                f.write("\n")

        # ---- Drift ---------------------------------------------------

        f.write("## Drift\n")
        for d in snapshot["drift"]:
            f.write(f"- {d}\n")

print("MSP Governance Engine Completed.")