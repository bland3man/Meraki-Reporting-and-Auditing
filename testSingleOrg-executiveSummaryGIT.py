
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
import json
import glob
from datetime import datetime
from dateutil import parser as dtparser

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether, Image
)
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics import renderPDF

# =============================================================================
# CONFIG
# =============================================================================

BASE_PATH  = r"C:\LOGS\Meraki"
LOGO_PATH  = r"C:\LOGS\Meraki\<ORG_NAME>Logo.png"   # <- place your logo here

# Brand palette
NAVY       = colors.HexColor("#0D2340")
RED        = colors.HexColor("#C8102E")
LIGHT_GRAY = colors.HexColor("#F4F6F9")
MID_GRAY   = colors.HexColor("#D0D4DC")
DARK_GRAY  = colors.HexColor("#4A5568")
WHITE      = colors.white
GREEN      = colors.HexColor("#1A7A4A")
AMBER      = colors.HexColor("#D97706")
CRITICAL   = colors.HexColor("#C8102E")

# =============================================================================
# HELPERS - PATH / FILE RESOLUTION
# =============================================================================

def current_quarter_label():
    now = datetime.now()
    q = ((now.month - 1) // 3) + 1
    return f"Q{q}{now.strftime('%Y')}"

def sanitize(name):
    import re
    return re.sub(r'[<>:"/\\|?*]', '_', name).strip().rstrip(".")

def find_snapshot(org_path):
    """
    Returns (snapshot_dict, run_type, source_path).
    Priority:
      1. Latest quarterly JSON under QUARTERLY/
      2. BASELINE JSON (initial run)
    """
    governance_path = os.path.join(org_path, "Governance")
    if not os.path.isdir(governance_path):
        return None, None, None

    # Search quarterly first
    quarterly_pattern = os.path.join(
        governance_path, "QUARTERLY", "**", "governance_*.json"
    )
    quarterly_files = sorted(glob.glob(quarterly_pattern, recursive=True))

    if quarterly_files:
        source = quarterly_files[-1]
        run_type = "QUARTERLY"
    else:
        baseline_path = os.path.join(governance_path, "BASELINE", "governance_baseline.json")
        if not os.path.exists(baseline_path):
            return None, None, None
        source = baseline_path
        run_type = "BASELINE"

    with open(source, "r", encoding="utf-8") as f:
        snapshot = json.load(f)

    return snapshot, run_type, source

def find_previous_dashboard(executive_dir):
    """Load the most recent prior Executive Dashboard JSON for trend delta."""
    pattern = os.path.join(executive_dir, "Executive_Dashboard_*.json")
    files = sorted(glob.glob(pattern))
    if not files:
        return None
    with open(files[-1], "r", encoding="utf-8") as f:
        return json.load(f)

def output_filename(org_folder, run_type, quarter_label):
    if run_type == "BASELINE":
        return f"{org_folder}_initialSummary.pdf"
    return f"{org_folder}_{quarter_label}Summary.pdf"

# =============================================================================
# HELPERS - ANALYSIS ENGINE
# =============================================================================

SEVERITY_WEIGHT = {"Critical": 10, "High": 5, "Medium": 3, "Low": 1, "Info": 0}

def build_finding(network, control, current, required, impact,
                  cis_map, nist_map, insurance_flag, severity, recommendation):
    return {
        "network":        network,
        "control":        control,
        "current":        current,
        "required":       required,
        "impact":         impact,
        "cis":            cis_map,
        "nist":           nist_map,
        "insurance":      insurance_flag,
        "severity":       severity,
        "recommendation": recommendation,
    }

def analyze_org(snapshot):
    """Run all compliance checks. Returns list of finding dicts."""
    findings = []
    networks = snapshot.get("networks", [])

    # ---- Org-Level: MFA ------------------------------------------
    if not snapshot.get("admin_mfa_enforced", False):
        findings.append(build_finding(
            "Organization",
            "Admin MFA Enforcement",
            "Not Enforced",
            "Enforced for all admins",
            "Dashboard admin accounts without MFA are a primary vector for account takeover. "
            "Cyber insurers frequently require MFA as a baseline control.",
            "CIS Control 6.5",
            "NIST SP 800-63B",
            True,
            "Critical",
            "Enable 'Require two-factor authentication' under Organization > Login Security immediately."
        ))

    # ---- Org-Level: Syslog / Logging Visibility ------------------
    any_syslog = False
    for net in networks:
        sl_raw = net.get("controls", {}).get("syslog_servers")
        if isinstance(sl_raw, dict) and sl_raw.get("servers"):
            any_syslog = True
            break
        elif isinstance(sl_raw, list) and sl_raw:
            any_syslog = True
            break
    if not any_syslog:
        findings.append(build_finding(
            "Organization",
            "Centralized Logging (Syslog)",
            "Not configured on any network",
            "Syslog forwarding to SIEM/log aggregator",
            "Without centralized logging, incident detection and forensic investigation are severely limited.",
            "CIS Control 8.2",
            "NIST SP 800-92",
            True,
            "High",
            "Configure syslog servers under each network pointing to your SIEM or syslog aggregator."
        ))

    # ---- Per-Network Checks --------------------------------------
    for net in networks:
        controls = net.get("controls", {})
        products = net.get("products", [])
        name     = net.get("network_name", "Unknown")

        # ---------- APPLIANCE CHECKS ------------------------------
        if "appliance" in products:

            # IDS/IPS
            ids_mode = (controls.get("ids") or {}).get("mode", "disabled")
            if ids_mode != "prevention":
                findings.append(build_finding(
                    name, "Intrusion Prevention (IDS/IPS)",
                    ids_mode, "prevention",
                    "Detection-only mode allows malicious traffic to pass. Prevention mode actively blocks threats.",
                    "CIS Control 13.3", "NIST CSF PR.PT-4",
                    True, "Critical" if ids_mode == "disabled" else "High",
                    "Set IDS mode to 'Prevention' with the 'Balanced' or 'Security' ruleset under Security & SD-WAN > Threat Protection."
                ))

            # AMP
            amp_mode = (controls.get("amp") or {}).get("mode", "disabled")
            if amp_mode != "enabled":
                findings.append(build_finding(
                    name, "Advanced Malware Protection (AMP)",
                    amp_mode, "enabled",
                    "AMP disabled means file-based malware passes through the appliance uninspected.",
                    "CIS Control 10.1", "NIST CSF DE.CM-4",
                    True, "High",
                    "Enable AMP under Security & SD-WAN > Threat Protection > Advanced Malware Protection."
                ))

            # Security Settings - Threat Grid
            sec = controls.get("security_settings") or {}
            if sec and not sec.get("threatgridApiKey"):
                findings.append(build_finding(
                    name, "Threat Grid Integration",
                    "Not configured", "Threat Grid API key set",
                    "Without Threat Grid, AMP operates in basic mode only. Cloud sandbox analysis is unavailable.",
                    "CIS Control 10.5", "NIST CSF DE.CM-4",
                    False, "Medium",
                    "Obtain a Cisco Threat Grid API key and configure it under Threat Protection settings."
                ))

            # VLANs / Segmentation
            vlans = controls.get("vlans") or []
            if len(vlans) < 2:
                findings.append(build_finding(
                    name, "Network Segmentation",
                    f"{len(vlans)} VLAN(s) configured",
                    "Minimum 2 VLANs (user/server or user/guest)",
                    "Flat networks allow unrestricted lateral movement. A single compromise can reach all hosts.",
                    "CIS Control 3.12", "NIST CSF PR.AC-5",
                    False, "High",
                    "Create dedicated VLANs for servers, users, IoT, and guest traffic with inter-VLAN firewall rules."
                ))

            # L7 Firewall
            l7 = (controls.get("l7_firewall") or {}).get("rules", [])
            if not l7:
                findings.append(build_finding(
                    name, "Layer 7 Application Firewall",
                    "No rules configured",
                    "Policy-based application and category blocking",
                    "Without L7 rules, all application traffic is permitted outbound including known-malicious categories.",
                    "CIS Control 9.3", "NIST CSF PR.PT-3",
                    False, "Medium",
                    "Configure L7 firewall rules to block high-risk categories: P2P, anonymizers, and malware sites."
                ))

            # Content Filtering
            cf = controls.get("content_filtering") or {}
            if not cf.get("blockedUrlCategories") and not cf.get("blockedUrlPatterns"):
                findings.append(build_finding(
                    name, "Content Filtering",
                    "No categories or patterns blocked",
                    "Malicious/inappropriate category blocking enabled",
                    "Unrestricted web browsing increases phishing and drive-by malware risk.",
                    "CIS Control 9.3", "NIST CSF PR.PT-3",
                    False, "Medium",
                    "Enable content filtering for categories including Malware, Phishing, Botnets, and Adult Content."
                ))

            # SNMP
            snmp = controls.get("snmp") or {}
            if snmp.get("access") == "community":
                findings.append(build_finding(
                    name, "SNMP Security",
                    "SNMPv1/v2c (community string)",
                    "SNMPv3 with authentication and encryption",
                    "SNMPv1/v2c community strings are transmitted in cleartext and allow MIB enumeration.",
                    "CIS Control 4.2", "NIST SP 800-115",
                    False, "Medium",
                    "Migrate to SNMPv3 with authPriv security level. Disable community string access."
                ))

            # Warm Spare
            warm_spare = controls.get("warm_spare") or {}
            if not warm_spare.get("enabled"):
                findings.append(build_finding(
                    name, "High Availability (Warm Spare)",
                    "Not configured",
                    "Warm spare enabled for HA",
                    "Single appliance is a single point of failure for all network connectivity.",
                    "CIS Control 11.3", "NIST CSF PR.IP-9",
                    False, "Low",
                    "Configure a warm spare MX for automatic failover under Security & SD-WAN > Warm Spare."
                ))

            # Client VPN auth
            client_vpn = controls.get("client_vpn") or {}
            if client_vpn.get("enabled") and client_vpn.get("authenticationMode") == "psk":
                findings.append(build_finding(
                    name, "Client VPN Authentication",
                    "Pre-shared key (PSK)",
                    "Active Directory or RADIUS authentication",
                    "PSK-based VPN authentication does not support per-user revocation or MFA enforcement.",
                    "CIS Control 6.3", "NIST SP 800-77",
                    True, "High",
                    "Switch Client VPN authentication to Active Directory or RADIUS to enable per-user control and MFA."
                ))

        # ---------- WIRELESS CHECKS -------------------------------
        if "wireless" in products:

            ssids   = controls.get("ssids") or []
            enabled = [s for s in ssids if s.get("enabled")]

            for ssid in enabled:
                ssid_name = ssid.get("name", f"SSID {ssid.get('number')}")
                enc       = ssid.get("wpaEncryptionMode", "unknown")
                auth      = ssid.get("authMode", "unknown")

                # Weak encryption
                if "WPA1" in str(enc) or auth == "open" or "TKIP" in str(enc).upper():
                    findings.append(build_finding(
                        name, f"Weak Wireless Encryption: {ssid_name}",
                        enc, "WPA2-Enterprise or WPA3",
                        "WPA1/TKIP or open authentication is trivially broken with widely available tools.",
                        "CIS Control 12.3", "NIST SP 800-97",
                        True, "Critical",
                        f"Upgrade SSID '{ssid_name}' to WPA3 or WPA2-Enterprise. Disable open authentication."
                    ))

                # No client isolation on non-corporate SSIDs
                if not ssid.get("lanIsolationEnabled") and "corp" not in ssid_name.lower():
                    findings.append(build_finding(
                        name, f"Client Isolation: {ssid_name}",
                        "Disabled", "Enabled for guest/shared SSIDs",
                        "Without client isolation, wireless clients can communicate directly, enabling peer attacks.",
                        "CIS Control 12.8", "NIST CSF PR.AC-5",
                        False, "Medium",
                        f"Enable 'Client isolation' on SSID '{ssid_name}' under Wireless > Access Control."
                    ))

                # No RADIUS on corporate SSID
                if ("corp" in ssid_name.lower() or "employee" in ssid_name.lower() or "staff" in ssid_name.lower()):
                    if not ssid.get("radiusEnabled"):
                        findings.append(build_finding(
                            name, f"802.1X Authentication: {ssid_name}",
                            "Not enabled", "RADIUS/802.1X required for corporate SSIDs",
                            "PSK-based authentication on corporate SSIDs allows credential sharing and no user accountability.",
                            "CIS Control 6.3", "NIST SP 800-97",
                            True, "High",
                            f"Configure RADIUS authentication on '{ssid_name}' with your Active Directory or NPS server."
                        ))

            # Excessive SSIDs
            if len(enabled) > 3:
                findings.append(build_finding(
                    name, "Excessive SSID Count",
                    f"{len(enabled)} SSIDs enabled",
                    "3 or fewer (corporate, guest, IoT)",
                    "Each additional SSID adds management overhead, consumes airtime, and increases attack surface.",
                    "Operational Best Practice", "NIST CSF ID.AM-1",
                    False, "Low",
                    "Consolidate SSIDs. Recommended pattern: Corp (802.1X), Guest (isolated), IoT (VLAN-separated)."
                ))

            # Air Marshal rogue SSIDs
            rogues = controls.get("rogue_ssids") or []
            if rogues:
                findings.append(build_finding(
                    name, "Rogue/Unauthorized SSIDs Detected",
                    f"{len(rogues)} rogue SSID(s) observed by Air Marshal",
                    "Zero rogue SSIDs",
                    "Rogue APs may be operated by threat actors for credential harvesting or man-in-the-middle attacks.",
                    "CIS Control 12.1", "NIST CSF DE.CM-7",
                    True, "High",
                    "Investigate all rogue SSIDs in Air Marshal. Physically locate and remove unauthorized APs."
                ))

            # RF: check for legacy 802.11b rates
            rf_details = controls.get("rf_profile_details") or []
            for rf in rf_details:
                band = rf.get("twoFourGhz") or {}
                if band.get("minBitrate") and float(band["minBitrate"]) <= 2:
                    findings.append(build_finding(
                        name, f"Legacy 802.11b Rates Enabled: {rf.get('name')}",
                        f"Min bitrate {band['minBitrate']} Mbps",
                        "Minimum 12 Mbps on 2.4 GHz",
                        "Allowing 1-2 Mbps legacy rates degrades airtime efficiency for all connected clients.",
                        "Wireless Best Practice", "NIST CSF PR.IP-1",
                        False, "Low",
                        "Set minimum 2.4 GHz bitrate to 12 Mbps or higher in RF Profile settings."
                    ))

        # ---------- SWITCH CHECKS ---------------------------------
        if "switch" in products:

            ports = controls.get("switch_ports") or []

            # VLAN 1 still in use
            vlan1_ports = [p for p in ports if p.get("vlan") == 1]
            if vlan1_ports:
                findings.append(build_finding(
                    name, "Default VLAN 1 in Use",
                    f"{len(vlan1_ports)} port(s) on VLAN 1",
                    "All ports on named, purpose-built VLANs",
                    "VLAN 1 is the default attack target for VLAN hopping and is well-known to attackers.",
                    "CIS Control 3.12", "NIST CSF PR.AC-5",
                    False, "Medium",
                    "Reassign all ports from VLAN 1 to named VLANs. Disable or isolate VLAN 1."
                ))

            # Ports without STP guard
            no_stp = [p for p in ports if not p.get("stpGuard") or p.get("stpGuard") == "disabled"]
            if len(no_stp) > len(ports) * 0.5 and ports:
                findings.append(build_finding(
                    name, "STP Guard Not Configured",
                    f"{len(no_stp)} of {len(ports)} ports lack STP guard",
                    "Root Guard or BPDU Guard on all access ports",
                    "Without STP guard, a rogue switch can claim root bridge status, redirecting all traffic.",
                    "CIS Control 3.12", "NIST SP 800-115",
                    False, "Medium",
                    "Enable BPDU Guard on access ports and Root Guard on uplink ports in Switch > Switch Ports."
                ))

            # No 802.1X policies
            access_policies = controls.get("switch_access_policies") or []
            if not access_policies:
                findings.append(build_finding(
                    name, "Switch Port Authentication (802.1X/MAB)",
                    "No access policies configured",
                    "802.1X or MAB on access switch ports",
                    "Without port authentication, any device connected to a switch port gains network access.",
                    "CIS Control 6.3", "NIST CSF PR.AC-3",
                    True, "Medium",
                    "Deploy 802.1X access policies with RADIUS. Use MAB as fallback for non-802.1X devices."
                ))

    return findings

# =============================================================================
# SCORING ENGINE
# =============================================================================

def compute_scores(findings, snapshot):
    high     = [f for f in findings if f["severity"] in ("Critical", "High")]
    medium   = [f for f in findings if f["severity"] == "Medium"]
    low      = [f for f in findings if f["severity"] in ("Low", "Info")]
    critical = [f for f in findings if f["severity"] == "Critical"]

    total_weight    = sum(SEVERITY_WEIGHT[f["severity"]] for f in findings)
    max_weight      = len(findings) * SEVERITY_WEIGHT["Critical"] if findings else 1
    risk_percent    = round((total_weight / max_weight) * 100, 1) if max_weight else 0
    security_score  = round(100 - risk_percent, 1)

    insurance_fails = [f for f in findings if f["insurance"] and f["severity"] in ("Critical", "High")]
    insurance_ok    = len(insurance_fails) == 0

    if security_score >= 90:
        maturity = "Optimized"
        maturity_color = GREEN
    elif security_score >= 75:
        maturity = "Managed"
        maturity_color = colors.HexColor("#2B7BBD")
    elif security_score >= 60:
        maturity = "Defined"
        maturity_color = AMBER
    else:
        maturity = "Reactive"
        maturity_color = CRITICAL

    mfa_ok      = snapshot.get("admin_mfa_enforced", False)
    ids_ok      = not any(f["control"] == "Intrusion Prevention (IDS/IPS)" for f in findings)
    amp_ok      = not any(f["control"] == "Advanced Malware Protection (AMP)" for f in findings)
    seg_ok      = not any(f["control"] == "Network Segmentation" for f in findings)
    logging_ok  = not any(f["control"] == "Centralized Logging (Syslog)" for f in findings)
    vpn_ok      = not any("VPN" in f["control"] for f in findings if f["severity"] in ("Critical", "High"))

    control_statuses = {
        "MFA Enforcement":      mfa_ok,
        "IDS/IPS Prevention":   ids_ok,
        "Malware Protection":   amp_ok,
        "Network Segmentation": seg_ok,
        "Centralized Logging":  logging_ok,
        "VPN Security":         vpn_ok,
    }

    controls_passed = sum(1 for v in control_statuses.values() if v)
    control_coverage = round((controls_passed / len(control_statuses)) * 100, 1)

    return {
        "security_score":   security_score,
        "risk_percent":     risk_percent,
        "maturity":         maturity,
        "maturity_color":   maturity_color,
        "insurance_ok":     insurance_ok,
        "insurance_fails":  insurance_fails,
        "control_coverage": control_coverage,
        "control_statuses": control_statuses,
        "critical":         critical,
        "high":             high,
        "medium":           medium,
        "low":              low,
    }

# =============================================================================
# PDF BUILDER
# =============================================================================

class PDFBuilder:

    def __init__(self, output_path, org_name, run_type, snapshot, findings, scores, prev_score):
        self.output_path = output_path
        self.org_name    = org_name
        self.run_type    = run_type
        self.snapshot    = snapshot
        self.findings    = findings
        self.scores      = scores
        self.prev_score  = prev_score
        self.story       = []
        self._setup_styles()

    def _setup_styles(self):
        base = getSampleStyleSheet()

        self.styles = {
            "title": ParagraphStyle(
                "ReportTitle",
                fontName="Helvetica-Bold",
                fontSize=22,
                textColor=NAVY,
                spaceAfter=4,
                alignment=TA_LEFT,
            ),
            "subtitle": ParagraphStyle(
                "Subtitle",
                fontName="Helvetica",
                fontSize=11,
                textColor=DARK_GRAY,
                spaceAfter=2,
                alignment=TA_LEFT,
            ),
            "section": ParagraphStyle(
                "SectionHeader",
                fontName="Helvetica-Bold",
                fontSize=13,
                textColor=WHITE,
                spaceAfter=0,
                spaceBefore=0,
                alignment=TA_LEFT,
            ),
            "subsection": ParagraphStyle(
                "SubSection",
                fontName="Helvetica-Bold",
                fontSize=10,
                textColor=NAVY,
                spaceBefore=8,
                spaceAfter=4,
            ),
            "body": ParagraphStyle(
                "Body",
                fontName="Helvetica",
                fontSize=9,
                textColor=colors.black,
                spaceAfter=4,
                leading=14,
            ),
            "small": ParagraphStyle(
                "Small",
                fontName="Helvetica",
                fontSize=8,
                textColor=DARK_GRAY,
                spaceAfter=2,
                leading=12,
            ),
            "finding_title": ParagraphStyle(
                "FindingTitle",
                fontName="Helvetica-Bold",
                fontSize=9,
                textColor=NAVY,
                spaceAfter=2,
            ),
            "label": ParagraphStyle(
                "Label",
                fontName="Helvetica-Bold",
                fontSize=8,
                textColor=DARK_GRAY,
                spaceAfter=0,
            ),
            "value": ParagraphStyle(
                "Value",
                fontName="Helvetica",
                fontSize=9,
                textColor=colors.black,
                spaceAfter=2,
            ),
            "rec": ParagraphStyle(
                "Recommendation",
                fontName="Helvetica-Oblique",
                fontSize=8,
                textColor=colors.HexColor("#1A5276"),
                spaceAfter=4,
                leading=12,
            ),
            "footer": ParagraphStyle(
                "Footer",
                fontName="Helvetica",
                fontSize=7,
                textColor=MID_GRAY,
                alignment=TA_CENTER,
            ),
            "score_big": ParagraphStyle(
                "ScoreBig",
                fontName="Helvetica-Bold",
                fontSize=36,
                textColor=NAVY,
                alignment=TA_CENTER,
                spaceAfter=0,
            ),
            "toc_item": ParagraphStyle(
                "TOCItem",
                fontName="Helvetica",
                fontSize=9,
                textColor=NAVY,
                spaceAfter=3,
                leading=14,
            ),
        }

    # ------------------------------------------------------------------
    # LAYOUT HELPERS
    # ------------------------------------------------------------------

    def _section_header(self, title):
        """Navy banner with white text."""
        table = Table(
            [[Paragraph(f"  {title}", self.styles["section"])]],
            colWidths=[7.5 * inch]
        )
        table.setStyle(TableStyle([
            ("BACKGROUND",  (0, 0), (-1, -1), NAVY),
            ("TOPPADDING",  (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING",(0,0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ]))
        self.story.append(table)
        self.story.append(Spacer(1, 6))

    def _severity_color(self, sev):
        return {
            "Critical": CRITICAL,
            "High":     colors.HexColor("#E05C1A"),
            "Medium":   AMBER,
            "Low":      GREEN,
            "Info":     colors.HexColor("#2B7BBD"),
        }.get(sev, DARK_GRAY)

    def _badge(self, text, bg_color):
        t = Table([[Paragraph(f"  {text}  ", ParagraphStyle(
            "badge", fontName="Helvetica-Bold", fontSize=8,
            textColor=WHITE, alignment=TA_CENTER))]],
            colWidths=[0.9 * inch])
        t.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, -1), bg_color),
            ("TOPPADDING",   (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 3),
            ("ROUNDEDCORNERS", [3]),
        ]))
        return t

    def _hr(self, color=MID_GRAY, thickness=0.5):
        self.story.append(HRFlowable(width="100%", thickness=thickness, color=color, spaceAfter=6))

    def _kv(self, label, value):
        data = [[
            Paragraph(label, self.styles["label"]),
            Paragraph(str(value), self.styles["value"])
        ]]
        t = Table(data, colWidths=[1.6 * inch, 5.9 * inch])
        t.setStyle(TableStyle([
            ("VALIGN",       (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING",   (0, 0), (-1, -1), 1),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 1),
        ]))
        self.story.append(t)

    # ------------------------------------------------------------------
    # COVER PAGE
    # ------------------------------------------------------------------

    def _build_cover(self):
        ts = self.snapshot.get("timestamp", "")
        try:
            dt_obj = datetime.strptime(ts, "%Y-%m-%d_%H%M%S")
            ts_display = dt_obj.strftime("%B %d, %Y  %I:%M %p")
        except Exception:
            ts_display = ts

        # Logo
        if os.path.exists(LOGO_PATH):
            try:
                img = Image(LOGO_PATH, width=2.2 * inch, height=0.7 * inch)
                self.story.append(img)
            except Exception:
                self.story.append(Spacer(1, 0.7 * inch))
        else:
            self.story.append(Spacer(1, 0.7 * inch))

        self.story.append(Spacer(1, 0.3 * inch))
        self.story.append(HRFlowable(width="100%", thickness=3, color=RED, spaceAfter=12))
        self.story.append(Spacer(1, 0.15 * inch))

        # Title — two lines
        self.story.append(Paragraph(
            "Network Security",
            ParagraphStyle("ct1", fontName="Helvetica-Bold", fontSize=28,
                           textColor=NAVY, spaceAfter=0, leading=34)
        ))
        self.story.append(Paragraph(
            "&amp; Governance Executive Report",
            ParagraphStyle("ct2", fontName="Helvetica-Bold", fontSize=28,
                           textColor=NAVY, spaceAfter=10, leading=34)
        ))

        self.story.append(Paragraph(
            self.org_name,
            ParagraphStyle("org", fontName="Helvetica", fontSize=16,
                           textColor=RED, spaceAfter=16)
        ))

        self.story.append(HRFlowable(width="100%", thickness=1, color=MID_GRAY, spaceAfter=12))
        self.story.append(Spacer(1, 0.15 * inch))

        # Score block
        score   = self.scores["security_score"]
        mat     = self.scores["maturity"]
        s_color = self.scores["maturity_color"]
        ins     = "COMPLIANT" if self.scores["insurance_ok"] else "REVIEW REQUIRED"
        ins_hex = "#1A7A4A" if self.scores["insurance_ok"] else "#C8102E"

        score_inner = Table([
            [
                Paragraph(
                    f"{score}%",
                    ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=36,
                                   textColor=s_color, alignment=TA_CENTER, leading=44)
                ),
                Paragraph(
                    f"<b>Security Posture Score</b><br/><br/>"
                    f"Maturity Level: <b>{mat}</b><br/>"
                    f"Run Type: <b>{self.run_type}</b><br/>"
                    f"Report Date: <b>{ts_display}</b>",
                    ParagraphStyle("scr", fontName="Helvetica", fontSize=10,
                                   textColor=NAVY, leading=16)
                ),
                Paragraph(
                    f"<b>Cyber Insurance</b><br/><br/>"
                    f"<font color='{ins_hex}'><b>{ins}</b></font><br/>"
                    f"High Findings: <b>{len(self.scores['critical']) + len(self.scores['high'])}</b><br/>"
                    f"Insurance Blockers: <b>{len(self.scores['insurance_fails'])}</b>",
                    ParagraphStyle("scr2", fontName="Helvetica", fontSize=10,
                                   textColor=NAVY, leading=16)
                ),
            ]
        ], colWidths=[1.8 * inch, 3.0 * inch, 2.7 * inch])

        score_inner.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, 0), LIGHT_GRAY),
            ("ALIGN",         (0, 0), (0, 0), "CENTER"),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING",    (0, 0), (-1, -1), 14),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
            ("LEFTPADDING",   (0, 0), (-1, -1), 12),
            ("BOX",           (0, 0), (-1, -1), 1, MID_GRAY),
            ("LINEAFTER",     (0, 0), (0, -1), 0.5, MID_GRAY),
            ("LINEAFTER",     (1, 0), (1, -1), 0.5, MID_GRAY),
        ]))

        self.story.append(score_inner)
        self.story.append(Spacer(1, 0.3 * inch))

        # Score delta vs prior period
        if self.prev_score is not None:
            delta = round(self.scores["security_score"] - self.prev_score, 1)
            arrow = "+" if delta >= 0 else ""
            delta_hex = "#1A7A4A" if delta >= 0 else "#C8102E"
            self.story.append(Paragraph(
                f"Score Change vs Prior Period: "
                f"<font color='{delta_hex}'><b>{arrow}{delta}%</b></font>",
                ParagraphStyle("delta", fontName="Helvetica", fontSize=11,
                               textColor=NAVY, spaceAfter=8)
            ))

        self.story.append(Spacer(1, 0.2 * inch))
        self.story.append(HRFlowable(width="100%", thickness=1, color=MID_GRAY, spaceAfter=8))
        self.story.append(Spacer(1, 0.1 * inch))
        self.story.append(Paragraph(
            "Prepared by ThinkSecureNet  |  Confidential &amp; Proprietary  |  For Authorized Distribution Only",
            ParagraphStyle("cf", fontName="Helvetica", fontSize=8,
                           textColor=DARK_GRAY, alignment=TA_CENTER)
        ))

        self.story.append(PageBreak())

    # ------------------------------------------------------------------
    # EXECUTIVE SUMMARY
    # ------------------------------------------------------------------

    def _build_executive_summary(self):
        self._section_header("01  EXECUTIVE SUMMARY")

        sc    = self.scores
        total = len(self.findings)
        nets  = self.snapshot.get("networks", [])

        self.story.append(Spacer(1, 6))
        self.story.append(Paragraph(
            f"This report presents the results of a comprehensive network governance audit for "
            f"<b>{self.org_name}</b> conducted on {self.snapshot.get('timestamp', 'N/A')}. "
            f"The audit evaluated {len(nets)} network(s) across security controls, wireless posture, "
            f"switching hygiene, VPN configuration, licensing health, and cyber insurance alignment.",
            self.styles["body"]
        ))
        self.story.append(Spacer(1, 4))

        # Scorecard table
        data = [
            ["Metric", "Result", "Status"],
            ["Security Posture Score", f"{sc['security_score']}%",
             "PASS" if sc['security_score'] >= 75 else "FAIL"],
            ["Maturity Level", sc["maturity"],
             "PASS" if sc["maturity"] in ("Optimized", "Managed") else "IMPROVE"],
            ["Control Coverage", f"{sc['control_coverage']}%",
             "PASS" if sc['control_coverage'] >= 80 else "FAIL"],
            ["Cyber Insurance Readiness",
             "Compliant" if sc["insurance_ok"] else "Non-Compliant",
             "PASS" if sc["insurance_ok"] else "FAIL"],
            ["Admin MFA Enforcement",
             "Enforced" if self.snapshot.get("admin_mfa_enforced") else "Not Enforced",
             "PASS" if self.snapshot.get("admin_mfa_enforced") else "FAIL"],
            ["Total Findings", str(total), "INFO"],
            ["Critical / High Findings",
             str(len(sc["critical"]) + len(sc["high"])),
             "FAIL" if sc["critical"] or sc["high"] else "PASS"],
        ]

        col_w = [3.0 * inch, 2.5 * inch, 2.0 * inch]
        t = Table(data, colWidths=col_w)
        row_styles = [
            ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
            ("GRID",         (0, 0), (-1, -1), 0.5, MID_GRAY),
            ("TOPPADDING",   (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
            ("LEFTPADDING",  (0, 0), (-1, -1), 8),
        ]
        # Color the status cells
        for i, row in enumerate(data[1:], start=1):
            status = row[2]
            if status == "PASS":
                row_styles.append(("TEXTCOLOR", (2, i), (2, i), GREEN))
                row_styles.append(("FONTNAME",  (2, i), (2, i), "Helvetica-Bold"))
            elif status == "FAIL":
                row_styles.append(("TEXTCOLOR", (2, i), (2, i), RED))
                row_styles.append(("FONTNAME",  (2, i), (2, i), "Helvetica-Bold"))

        t.setStyle(TableStyle(row_styles))
        self.story.append(t)
        self.story.append(Spacer(1, 10))

        # Narrative assessment
        self._section_header("02  OVERALL ASSESSMENT")
        self.story.append(Spacer(1, 6))

        if sc["security_score"] >= 90:
            narrative = (
                "The organization demonstrates an <b>Optimized</b> security posture. Core controls are correctly "
                "deployed and enforced. Continued improvement should focus on advanced threat hunting, automation "
                "of compliance checks, and maintaining current patch and firmware levels."
            )
        elif sc["security_score"] >= 75:
            narrative = (
                "The organization demonstrates a <b>Managed</b> security posture with foundational controls in place. "
                "Identified gaps represent optimization opportunities rather than critical exposures. "
                "Priority should be given to closing medium-severity findings within the next 30-60 days."
            )
        elif sc["security_score"] >= 60:
            narrative = (
                "The organization is operating at a <b>Defined</b> maturity level with significant control gaps. "
                "Several findings present material risk that should be remediated immediately. "
                "The organization may not meet minimum cyber insurance requirements in current state."
            )
        else:
            narrative = (
                "The organization is currently in a <b>Reactive</b> security posture. Critical control failures "
                "represent immediate, exploitable risks. Urgent remediation is required. "
                "This posture is likely incompatible with current cyber insurance policy requirements."
            )

        self.story.append(Paragraph(narrative, self.styles["body"]))
        self.story.append(Spacer(1, 10))

    # ------------------------------------------------------------------
    # FINDINGS SUMMARY
    # ------------------------------------------------------------------

    def _build_findings_summary(self):
        self._section_header("03  RISK FINDINGS SUMMARY")
        self.story.append(Spacer(1, 6))

        sc = self.scores
        data = [
            ["Severity", "Count", "Insurance Impact", "Primary CIS Controls"],
            ["Critical", str(len(sc["critical"])), "Yes", "CIS 6, 13"],
            ["High",     str(len(sc["high"])),     "Varies", "CIS 3, 9, 10, 12"],
            ["Medium",   str(len(sc["medium"])),   "No", "CIS 4, 8, 9"],
            ["Low",      str(len(sc["low"])),       "No", "Operational"],
        ]

        col_w = [1.5*inch, 1.0*inch, 2.0*inch, 3.0*inch]
        t = Table(data, colWidths=col_w)
        sev_colors = [None, CRITICAL, colors.HexColor("#E05C1A"), AMBER, GREEN]
        styles_list = [
            ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 9),
            ("GRID",         (0, 0), (-1, -1), 0.5, MID_GRAY),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
            ("TOPPADDING",   (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
            ("LEFTPADDING",  (0, 0), (-1, -1), 8),
        ]
        for i, c in enumerate(sev_colors[1:], start=1):
            styles_list.append(("TEXTCOLOR", (0, i), (0, i), c))
            styles_list.append(("FONTNAME",  (0, i), (0, i), "Helvetica-Bold"))
        t.setStyle(TableStyle(styles_list))
        self.story.append(t)
        self.story.append(Spacer(1, 10))

    # ------------------------------------------------------------------
    # CONTROL COMPLIANCE MATRIX
    # ------------------------------------------------------------------

    def _build_compliance_matrix(self):
        self._section_header("04  CONTROL COMPLIANCE MATRIX")
        self.story.append(Spacer(1, 6))

        data = [["Control", "Status", "CIS Reference", "NIST Reference"]]
        control_map = {
            "MFA Enforcement":       ("CIS Control 6.5",  "NIST SP 800-63B"),
            "IDS/IPS Prevention":    ("CIS Control 13.3", "NIST CSF PR.PT-4"),
            "Malware Protection":    ("CIS Control 10.1", "NIST CSF DE.CM-4"),
            "Network Segmentation":  ("CIS Control 3.12", "NIST CSF PR.AC-5"),
            "Centralized Logging":   ("CIS Control 8.2",  "NIST SP 800-92"),
            "VPN Security":          ("CIS Control 6.3",  "NIST SP 800-77"),
        }

        for ctrl, passed in self.scores["control_statuses"].items():
            cis, nist = control_map.get(ctrl, ("", ""))
            data.append([ctrl, "PASS" if passed else "FAIL", cis, nist])

        col_w = [2.5*inch, 1.0*inch, 2.0*inch, 2.0*inch]
        t = Table(data, colWidths=col_w)
        ts = [
            ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 9),
            ("GRID",         (0, 0), (-1, -1), 0.5, MID_GRAY),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
            ("TOPPADDING",   (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
            ("LEFTPADDING",  (0, 0), (-1, -1), 8),
        ]
        for i, row in enumerate(data[1:], start=1):
            if row[1] == "PASS":
                ts.append(("TEXTCOLOR", (1, i), (1, i), GREEN))
                ts.append(("FONTNAME",  (1, i), (1, i), "Helvetica-Bold"))
            else:
                ts.append(("TEXTCOLOR", (1, i), (1, i), RED))
                ts.append(("FONTNAME",  (1, i), (1, i), "Helvetica-Bold"))
        t.setStyle(TableStyle(ts))
        self.story.append(t)
        self.story.append(Spacer(1, 10))

    # ------------------------------------------------------------------
    # DETAILED RISK REGISTER
    # ------------------------------------------------------------------

    def _build_risk_register(self):
        self._section_header("05  DETAILED RISK REGISTER")
        self.story.append(Spacer(1, 6))

        for sev_label in ("Critical", "High", "Medium", "Low"):
            bucket = [f for f in self.findings if f["severity"] == sev_label]
            if not bucket:
                continue

            s_color = self._severity_color(sev_label)

            self.story.append(Paragraph(
                f"{sev_label} Severity  ({len(bucket)} finding{'s' if len(bucket) != 1 else ''})",
                ParagraphStyle("sh", fontName="Helvetica-Bold", fontSize=11,
                               textColor=s_color, spaceBefore=8, spaceAfter=4)
            ))
            self._hr(s_color, 1)

            for f in bucket:
                block = [
                    [
                        Paragraph(f['control'], self.styles["finding_title"]),
                        self._badge(f["severity"], s_color),
                    ]
                ]
                hdr = Table(block, colWidths=[6.5*inch, 1.0*inch])
                hdr.setStyle(TableStyle([
                    ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING",   (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING",(0, 0), (-1, -1), 2),
                ]))
                self.story.append(hdr)

                detail_data = [
                    [Paragraph("Network",       self.styles["label"]),
                     Paragraph(f["network"],    self.styles["value"]),
                     Paragraph("Insurance",     self.styles["label"]),
                     Paragraph("Yes" if f["insurance"] else "No", self.styles["value"])],
                    [Paragraph("Current State", self.styles["label"]),
                     Paragraph(str(f["current"]), self.styles["value"]),
                     Paragraph("CIS Reference", self.styles["label"]),
                     Paragraph(f["cis"],         self.styles["value"])],
                    [Paragraph("Required State",self.styles["label"]),
                     Paragraph(str(f["required"]),self.styles["value"]),
                     Paragraph("NIST Reference",self.styles["label"]),
                     Paragraph(f["nist"],         self.styles["value"])],
                    [Paragraph("Business Impact",self.styles["label"]),
                     Paragraph(f["impact"],       self.styles["body"]),
                     "", ""],
                    [Paragraph("Recommendation",self.styles["label"]),
                     Paragraph(f["recommendation"], self.styles["rec"]),
                     "", ""],
                ]
                d_table = Table(detail_data, colWidths=[1.3*inch, 2.5*inch, 1.3*inch, 2.4*inch])
                d_table.setStyle(TableStyle([
                    ("BACKGROUND",   (0, 0), (-1, -1), LIGHT_GRAY),
                    ("VALIGN",       (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING",   (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
                    ("LEFTPADDING",  (0, 0), (-1, -1), 6),
                    ("SPAN",         (1, 3), (3, 3)),
                    ("SPAN",         (1, 4), (3, 4)),
                    ("BOX",          (0, 0), (-1, -1), 0.5, MID_GRAY),
                    ("LINEBELOW",    (0, 0), (-1, -1), 0.25, MID_GRAY),
                ]))
                self.story.append(KeepTogether([hdr, d_table, Spacer(1, 6)]))

    # ------------------------------------------------------------------
    # REMEDIATION ROADMAP
    # ------------------------------------------------------------------

    def _build_roadmap(self):
        self._section_header("06  REMEDIATION ROADMAP")
        self.story.append(Spacer(1, 6))
        self.story.append(Paragraph(
            "The following roadmap prioritizes remediation actions by risk severity and operational impact. "
            "All timelines assume normal change management processes.",
            self.styles["body"]
        ))
        self.story.append(Spacer(1, 6))

        phases = [
            ("Immediate (0-30 Days) — Critical &amp; High",  CRITICAL,
             [f for f in self.findings if f["severity"] in ("Critical", "High")]),
            ("Short-Term (30-60 Days) — Medium",              AMBER,
             [f for f in self.findings if f["severity"] == "Medium"]),
            ("Planned (60-90 Days) — Low",                    GREEN,
             [f for f in self.findings if f["severity"] == "Low"]),
        ]

        for phase_title, phase_color, items in phases:
            if not items:
                continue
            self.story.append(Paragraph(
                phase_title,
                ParagraphStyle("ph", fontName="Helvetica-Bold", fontSize=10,
                               textColor=phase_color, spaceBefore=8, spaceAfter=4)
            ))
            data = [["#", "Network", "Control", "Recommendation"]]
            for i, f in enumerate(items, start=1):
                data.append([
                    str(i),
                    f["network"],
                    f["control"],
                    f["recommendation"][:80] + ("..." if len(f["recommendation"]) > 80 else "")
                ])
            t = Table(data, colWidths=[0.3*inch, 1.4*inch, 2.0*inch, 3.8*inch])
            t.setStyle(TableStyle([
                ("BACKGROUND",    (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR",     (0, 0), (-1, 0), WHITE),
                ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE",      (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
                ("GRID",          (0, 0), (-1, -1), 0.5, MID_GRAY),
                ("TOPPADDING",    (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING",   (0, 0), (-1, -1), 6),
                ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ]))
            self.story.append(t)
            self.story.append(Spacer(1, 8))

    # ------------------------------------------------------------------
    # LICENSING & INVENTORY
    # ------------------------------------------------------------------

    def _build_licensing(self):
        self._section_header("07  LICENSING &amp; INVENTORY")
        self.story.append(Spacer(1, 6))

        lic = self.snapshot.get("licensing") or {}
        overview = (lic.get("overview") or {})

        if lic.get("error"):
            self.story.append(Paragraph(f"Licensing Error: {lic['error']}", self.styles["body"]))
        else:
            status  = overview.get("status", "N/A")
            exp     = overview.get("expirationDate", "N/A")
            days    = overview.get("daysRemaining", "N/A")
            lic_d   = overview.get("licensedDeviceCounts", "N/A")

            days_int = int(days) if str(days).isdigit() else None
            days_color = RED if days_int and days_int < 60 else (AMBER if days_int and days_int < 180 else GREEN)

            data = [
                ["License Status", status],
                ["Expiration Date", exp],
                ["Days Remaining", str(days)],
                ["Licensed Devices", str(lic_d)],
            ]
            t = Table(data, colWidths=[2.5*inch, 5.0*inch])
            ts_list = [
                ("FONTSIZE",     (0, 0), (-1, -1), 9),
                ("FONTNAME",     (0, 0), (-1, -1), "Helvetica"),
                ("FONTNAME",     (0, 0), (0, -1),  "Helvetica-Bold"),
                ("ROWBACKGROUNDS",(0, 0), (-1, -1), [WHITE, LIGHT_GRAY]),
                ("GRID",         (0, 0), (-1, -1), 0.5, MID_GRAY),
                ("TOPPADDING",   (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
                ("LEFTPADDING",  (0, 0), (-1, -1), 8),
            ]
            if days_int and days_int < 60:
                ts_list.append(("TEXTCOLOR", (1, 2), (1, 2), RED))
                ts_list.append(("FONTNAME",  (1, 2), (1, 2), "Helvetica-Bold"))
            t.setStyle(TableStyle(ts_list))
            self.story.append(t)

            if days_int and days_int < 60:
                self.story.append(Spacer(1, 4))
                self.story.append(Paragraph(
                    f"WARNING: License expires in {days} days. Initiate renewal immediately to avoid service interruption.",
                    ParagraphStyle("warn", fontName="Helvetica-Bold", fontSize=9, textColor=RED)
                ))

        self.story.append(Spacer(1, 8))

        # Inventory count
        inventory = self.snapshot.get("inventoryDevices") or []
        devices   = self.snapshot.get("devices") or []
        if inventory or devices:
            self.story.append(Paragraph(
                f"Total Claimed Devices: {len(inventory)}  |  Live Device Records: {len(devices)}",
                self.styles["body"]
            ))

    # ------------------------------------------------------------------
    # NETWORK SUMMARY TABLE
    # ------------------------------------------------------------------

    def _build_network_summary(self):
        self._section_header("08  NETWORK SUMMARY")
        self.story.append(Spacer(1, 6))

        nets = self.snapshot.get("networks", [])
        data = [["Network Name", "Products", "VLANs", "SSIDs", "IDS", "AMP", "Syslog"]]

        for net in nets:
            c   = net.get("controls", {})
            ids = (c.get("ids") or {}).get("mode", "N/A")
            amp = (c.get("amp") or {}).get("mode", "N/A")
            vl  = len(c.get("vlans") or [])
            ss  = len([s for s in (c.get("ssids") or []) if s.get("enabled")])
            sl_raw = c.get("syslog_servers")
            sl_list = (sl_raw.get("servers") if isinstance(sl_raw, dict) else sl_raw) or []
            sl = "Yes" if sl_list else "No"
            data.append([
                net.get("network_name", ""),
                ", ".join(net.get("products", [])),
                str(vl) if vl else "N/A",
                str(ss) if ss else "N/A",
                ids, amp, sl
            ])

        col_w = [2.0*inch, 1.4*inch, 0.6*inch, 0.6*inch, 1.0*inch, 0.9*inch, 0.7*inch]
        t = Table(data, colWidths=col_w)
        ts = [
            ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
            ("GRID",         (0, 0), (-1, -1), 0.5, MID_GRAY),
            ("TOPPADDING",   (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
            ("LEFTPADDING",  (0, 0), (-1, -1), 6),
            ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
        ]
        for i, row in enumerate(data[1:], start=1):
            ids_val = row[4]
            amp_val = row[5]
            sl_val  = row[6]
            if ids_val != "prevention":
                ts.append(("TEXTCOLOR", (4, i), (4, i), RED))
            if amp_val != "enabled":
                ts.append(("TEXTCOLOR", (5, i), (5, i), RED))
            if sl_val == "No":
                ts.append(("TEXTCOLOR", (6, i), (6, i), AMBER))
        t.setStyle(TableStyle(ts))
        self.story.append(t)
        self.story.append(Spacer(1, 10))

    # ------------------------------------------------------------------
    # RISK ACCEPTANCE
    # ------------------------------------------------------------------

    def _build_risk_acceptance(self):
        self._section_header("09  RISK ACCEPTANCE")
        self.story.append(Spacer(1, 6))
        self.story.append(Paragraph(
            "Controls listed below may be formally accepted if documented business justification exists "
            "and an authorized executive approves. Accepted risks should be reviewed quarterly. "
            "Insurance-impacting findings may not be eligible for acceptance under active cyber insurance policies.",
            self.styles["body"]
        ))
        self.story.append(Spacer(1, 6))

        data = [["Control", "Network", "Severity", "Insurance Impact", "Signature / Date"]]
        for f in self.findings:
            data.append([
                f["control"], f["network"], f["severity"],
                "Yes" if f["insurance"] else "No", "_____________________"
            ])

        col_w = [2.4*inch, 1.5*inch, 0.9*inch, 1.2*inch, 1.5*inch]
        t = Table(data, colWidths=col_w)
        t.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR",    (0, 0), (-1, 0), WHITE),
            ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
            ("GRID",         (0, 0), (-1, -1), 0.5, MID_GRAY),
            ("TOPPADDING",   (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
            ("LEFTPADDING",  (0, 0), (-1, -1), 6),
        ]))
        self.story.append(t)
        self.story.append(Spacer(1, 10))

    # ------------------------------------------------------------------
    # HEADER / FOOTER CANVAS
    # ------------------------------------------------------------------

    def _header_footer(self, canvas, doc):
        canvas.saveState()
        w, h = letter

        # Header bar
        canvas.setFillColor(NAVY)
        canvas.rect(0, h - 0.45 * inch, w, 0.45 * inch, fill=True, stroke=False)

        # Logo in header
        if os.path.exists(LOGO_PATH):
            try:
                canvas.drawImage(
                    LOGO_PATH,
                    0.3 * inch, h - 0.40 * inch,
                    width=1.6 * inch, height=0.32 * inch,
                    preserveAspectRatio=True, mask="auto"
                )
            except Exception:
                pass

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(WHITE)
        canvas.drawRightString(w - 0.4 * inch, h - 0.28 * inch,
                               f"ThinkSecureNet  |  {self.org_name}  |  CONFIDENTIAL")

        # Red accent line
        canvas.setStrokeColor(RED)
        canvas.setLineWidth(2)
        canvas.line(0, h - 0.47 * inch, w, h - 0.47 * inch)

        # Footer
        canvas.setStrokeColor(MID_GRAY)
        canvas.setLineWidth(0.5)
        canvas.line(0.5 * inch, 0.45 * inch, w - 0.5 * inch, 0.45 * inch)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(DARK_GRAY)
        canvas.drawString(0.5 * inch, 0.3 * inch,
                          "ThinkSecureNet Network Security & Governance Report  |  Confidential & Proprietary")
        canvas.drawRightString(w - 0.5 * inch, 0.3 * inch, f"Page {doc.page}")

        canvas.restoreState()

    # ------------------------------------------------------------------
    # BUILD
    # ------------------------------------------------------------------

    def build(self):
        doc = SimpleDocTemplate(
            self.output_path,
            pagesize=letter,
            rightMargin=0.5 * inch,
            leftMargin=0.5 * inch,
            topMargin=0.65 * inch,
            bottomMargin=0.65 * inch,
        )

        self._build_cover()
        self._build_executive_summary()
        self._build_findings_summary()
        self._build_compliance_matrix()
        self._build_risk_register()
        self._build_roadmap()
        self._build_licensing()
        self._build_network_summary()
        self._build_risk_acceptance()

        doc.build(
            self.story,
            onFirstPage=lambda c, d: None,       # cover page - no header/footer
            onLaterPages=self._header_footer,
        )

# =============================================================================
# DASHBOARD JSON EXPORT
# =============================================================================

def save_dashboard_json(executive_dir, org_name, timestamp, scores, findings):
    sc = scores
    data = {
        "organization":          org_name,
        "timestamp":             timestamp,
        "security_score":        sc["security_score"],
        "risk_score":            sc["risk_percent"],
        "maturity_level":        sc["maturity"],
        "insurance_compliant":   sc["insurance_ok"],
        "control_coverage_percent": sc["control_coverage"],
        "high_findings":         len(sc["critical"]) + len(sc["high"]),
        "medium_findings":       len(sc["medium"]),
        "low_findings":          len(sc["low"]),
        "total_findings":        len(findings),
        "control_statuses":      sc["control_statuses"],
        "findings_summary": [
            {
                "network":   f["network"],
                "control":   f["control"],
                "severity":  f["severity"],
                "insurance": f["insurance"],
            }
            for f in findings
        ]
    }
    path = os.path.join(executive_dir, f"Executive_Dashboard_{timestamp}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4)
    return path

# =============================================================================
# MAIN
# =============================================================================

if not os.path.isdir(BASE_PATH):
    print(f"[ERROR] BASE_PATH not found: {BASE_PATH}")
    exit(1)

timestamp     = datetime.now().strftime("%Y-%m-%d_%H%M%S")
quarter_label = current_quarter_label()

org_dirs = [
    os.path.join(BASE_PATH, d)
    for d in sorted(os.listdir(BASE_PATH))
    if os.path.isdir(os.path.join(BASE_PATH, d))
    and d.lower() != "assets"
]

if not org_dirs:
    print("[ERROR] No organization folders found under BASE_PATH.")
    exit(1)

# --- Org selection menu ---
print("\nAvailable Organizations:")
for idx, org_path in enumerate(org_dirs):
    print(f"  {idx + 1}. {os.path.basename(org_path)}")

selection = input("\nEnter number of organization to process: ").strip()

try:
    selected_index = int(selection) - 1
    if selected_index < 0 or selected_index >= len(org_dirs):
        raise ValueError
except ValueError:
    print("[ERROR] Invalid selection.")
    exit(1)

org_path   = org_dirs[selected_index]
org_folder = os.path.basename(org_path)

snapshot, run_type, source_path = find_snapshot(org_path)
if snapshot is None:
    print(f"[ERROR] No governance snapshot found for: {org_folder}")
    exit(1)

org_name = snapshot.get("organization", org_folder)
print(f"\n[PROCESSING] {org_name}  ({run_type})  source: {os.path.basename(source_path)}")

executive_dir = os.path.join(org_path, "ExecutiveSummary")
os.makedirs(executive_dir, exist_ok=True)

# Trend: load previous dashboard score
prev_data  = find_previous_dashboard(executive_dir)
prev_score = prev_data.get("security_score") if prev_data else None

# Run analysis
findings = analyze_org(snapshot)
scores   = compute_scores(findings, snapshot)

# Output filename
pdf_name = output_filename(org_folder, run_type, quarter_label)
pdf_path = os.path.join(executive_dir, pdf_name)

# Build PDF
builder = PDFBuilder(
    output_path=pdf_path,
    org_name=org_name,
    run_type=run_type,
    snapshot=snapshot,
    findings=findings,
    scores=scores,
    prev_score=prev_score,
)
builder.build()

# Save dashboard JSON for next run trend comparison
save_dashboard_json(executive_dir, org_name, timestamp, scores, findings)

print(f"  [OK] PDF  -> {pdf_path}")
print(f"       Score: {scores['security_score']}%  |  Maturity: {scores['maturity']}  |  "
      f"Findings: {len(findings)}  |  Insurance: {'OK' if scores['insurance_ok'] else 'REVIEW'}")

print("\nThinkSecureNet Executive Governance Reports Generated.")
