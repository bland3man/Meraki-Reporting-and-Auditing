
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
from datetime import datetime, timezone
from collections import defaultdict
from typing import Dict, List, Set, Optional

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether, Image
)

# ==========================================================
# CONFIG
# ==========================================================

LOG_ROOT   = r"C:\LOGS\Meraki"
MASTER_PDF = os.path.join(LOG_ROOT, "ALERTS_LOG.pdf")
LOGO_PATH  = os.path.join(LOG_ROOT, "<ORG_NAME>Logo.png")

API_KEY = os.environ.get("MERAKI_API_KEY")
if not API_KEY:
    raise Exception("MERAKI_API_KEY not set")

dashboard = meraki.DashboardAPI(
    API_KEY,
    suppress_logging=True,
    maximum_retries=3
)

# ==========================================================
# BRAND COLORS
# ==========================================================

NAVY        = colors.HexColor("#0D2340")
RED         = colors.HexColor("#C8102E")
LIGHT_GRAY  = colors.HexColor("#F4F6F9")
MID_GRAY    = colors.HexColor("#D0D4DC")
DARK_GRAY   = colors.HexColor("#4A5568")
WHITE       = colors.white
GREEN       = colors.HexColor("#1A7A4A")
AMBER       = colors.HexColor("#D97706")
CRITICAL_C  = colors.HexColor("#C8102E")
IMPORTANT_C = colors.HexColor("#E05C1A")
INFO_C      = colors.HexColor("#2B7BBD")

PRIORITY_COLOR = {
    "CRITICAL":      CRITICAL_C,
    "IMPORTANT":     IMPORTANT_C,
    "INFORMATIONAL": INFO_C,
}

# ==========================================================
# PRODUCT TYPES
# ==========================================================

PRODUCT_TYPES: List[Optional[str]] = [
    None,
    "appliance",
    "camera",
    "cellularGateway",
    "platform",
    "sensor",
    "sm",
    "switch",
    "wireless",
]

PRODUCT_LABELS: Dict[Optional[str], str] = {
    None:              "General / Cross-Product",
    "appliance":       "Appliance (MX / vMX)",
    "camera":          "Camera (MV)",
    "cellularGateway": "Cellular Gateway (MG)",
    "platform":        "Platform / Cloud",
    "sensor":          "Sensor (MT)",
    "sm":              "Systems Manager (SM)",
    "switch":          "Switch (MS / Catalyst)",
    "wireless":        "Wireless (MR / Catalyst AP)",
}

# ==========================================================
# PRIORITY
# ==========================================================

ALERT_PRIORITY: Dict[str, str] = {
    "applianceDown":         "CRITICAL",
    "vpnConnectivityChange": "CRITICAL",
    "gatewayDown":           "CRITICAL",
    "switchDown":            "CRITICAL",
    "failoverEvent":         "CRITICAL",
    "dhcpNoLeases":          "CRITICAL",
    "rogueDhcp":             "CRITICAL",
    "newDhcpServer":         "CRITICAL",
    "ampMalwareBlocked":     "CRITICAL",
    "ampMalwareDetected":    "CRITICAL",
    "powerSupplyDown":       "CRITICAL",
    "nodeHardwareFailure":   "CRITICAL",
    "cellularUpDown":            "IMPORTANT",
    "repeaterDown":              "IMPORTANT",
    "gatewayToRepeater":         "IMPORTANT",
    "portDown":                  "IMPORTANT",
    "portError":                 "IMPORTANT",
    "cameraDown":                "IMPORTANT",
    "switchCriticalTemperature": "IMPORTANT",
    "ipConflict":                "IMPORTANT",
    "ip6Conflict":               "IMPORTANT",
    "rogueAp":                   "IMPORTANT",
    "udldError":                 "IMPORTANT",
    "rpsBackup":                 "IMPORTANT",
    "pccExpiredApnsCert":        "IMPORTANT",
}

PRIORITY_ORDER = {"CRITICAL": 0, "IMPORTANT": 1, "INFORMATIONAL": 2}

def get_priority(type_id: str) -> str:
    return ALERT_PRIORITY.get(type_id, "INFORMATIONAL")

def safe_org_filename(org_name: str) -> str:
    name = re.sub(r",", "", org_name)
    name = re.sub(r"(?i)\bLLC\b", "", name)
    name = re.sub(r"\s+", "_", name.strip())
    return re.sub(r"_+$", "", name)

# ==========================================================
# STYLES
# ==========================================================

def build_styles() -> Dict:
    return {
        "cover_title_line": ParagraphStyle("cover_title_line",
            fontName="Helvetica-Bold", fontSize=28,
            textColor=NAVY, spaceAfter=0, leading=34),
        "cover_org": ParagraphStyle("cover_org",
            fontName="Helvetica-Bold", fontSize=16,
            textColor=RED, spaceAfter=16, alignment=TA_LEFT),
        "cover_meta": ParagraphStyle("cover_meta",
            fontName="Helvetica", fontSize=9,
            textColor=DARK_GRAY, alignment=TA_CENTER, spaceAfter=3),
        "section": ParagraphStyle("section",
            fontName="Helvetica-Bold", fontSize=12,
            textColor=WHITE, spaceAfter=0, alignment=TA_LEFT),
        "subsection": ParagraphStyle("subsection",
            fontName="Helvetica-Bold", fontSize=10,
            textColor=NAVY, spaceBefore=8, spaceAfter=4),
        "body": ParagraphStyle("body",
            fontName="Helvetica", fontSize=9,
            textColor=colors.black, spaceAfter=4, leading=14),
        "small": ParagraphStyle("small",
            fontName="Helvetica", fontSize=8,
            textColor=DARK_GRAY, spaceAfter=2, leading=12),
        "label": ParagraphStyle("label",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=DARK_GRAY, spaceAfter=0),
        "table_hdr": ParagraphStyle("table_hdr",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=WHITE, alignment=TA_CENTER),
        "table_hdr_left": ParagraphStyle("table_hdr_left",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=WHITE, alignment=TA_LEFT),
        "cell": ParagraphStyle("cell",
            fontName="Helvetica", fontSize=8,
            textColor=colors.black, leading=11),
        "cell_center": ParagraphStyle("cell_center",
            fontName="Helvetica", fontSize=8,
            textColor=colors.black, leading=11, alignment=TA_CENTER),
        "cell_bold": ParagraphStyle("cell_bold",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=colors.black, leading=11),
        "have_email": ParagraphStyle("have_email",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=GREEN, leading=11),
        "no_email": ParagraphStyle("no_email",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=CRITICAL_C, leading=11),
        "disabled_style": ParagraphStyle("disabled_style",
            fontName="Helvetica", fontSize=8,
            textColor=DARK_GRAY, leading=11),
    }

# ==========================================================
# LAYOUT HELPERS
# ==========================================================

def section_banner(title: str, styles: Dict, number: str = "") -> list:
    label = f"  {number}  {title}" if number else f"  {title}"
    t = Table([[Paragraph(label, styles["section"])]], colWidths=[7.5 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), NAVY),
        ("TOPPADDING",    (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
    ]))
    return [Spacer(1, 10), t, Spacer(1, 8)]


def std_table(data: list, col_widths: list) -> Table:
    t = Table(data, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR",     (0, 0), (-1, 0), WHITE),
        ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0), 8),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 6),
        ("GRID",          (0, 0), (-1, -1), 0.4, MID_GRAY),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
        ("VALIGN",        (0, 0), (-1, -1), "TOP"),
    ]))
    return t


def header_footer(canvas, doc):
    canvas.saveState()
    w, h = letter

    canvas.setFillColor(NAVY)
    canvas.rect(0, h - 0.45 * inch, w, 0.45 * inch, fill=True, stroke=False)

    canvas.setStrokeColor(RED)
    canvas.setLineWidth(2)
    canvas.line(0, h - 0.47 * inch, w, h - 0.47 * inch)

    if os.path.exists(LOGO_PATH):
        try:
            canvas.drawImage(LOGO_PATH,
                0.3 * inch, h - 0.41 * inch,
                width=1.6 * inch, height=0.32 * inch,
                preserveAspectRatio=True, mask="auto")
        except Exception:
            pass

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(WHITE)
    canvas.drawRightString(w - 0.4 * inch, h - 0.28 * inch,
        "<ORG_NAME>  |  Meraki Alert Catalog  |  CONFIDENTIAL")

    canvas.setStrokeColor(MID_GRAY)
    canvas.setLineWidth(0.5)
    canvas.line(0.5 * inch, 0.45 * inch, w - 0.5 * inch, 0.45 * inch)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(DARK_GRAY)
    canvas.drawString(0.5 * inch, 0.3 * inch,
        "<ORG_NAME>  |  Meraki Alert Type Master Catalog  |  Confidential and Proprietary")
    canvas.drawRightString(w - 0.5 * inch, 0.3 * inch, f"Page {doc.page}")

    canvas.restoreState()

# ==========================================================
# ORG PDF BUILDER
# ==========================================================

BASELINE_IDS = [
    "applianceDown", "vpnConnectivityChange", "failoverEvent",
    "rogueDhcp", "switchDown", "powerSupplyDown", "gatewayDown",
    "cellularUpDown", "ampMalwareDetected", "dhcpNoLeases",
]

BASELINE_META = {
    "applianceDown":         ("Appliance Went Down",       "All orgs (MX / vMX)"),
    "vpnConnectivityChange": ("VPN Connectivity Changed",  "All orgs with site-to-site VPN"),
    "failoverEvent":         ("WAN Failover Occurred",     "All orgs with dual WAN"),
    "rogueDhcp":             ("Rogue DHCP Detected",       "All orgs"),
    "switchDown":            ("Switch Went Offline",       "Orgs with managed switches"),
    "powerSupplyDown":       ("Power Supply Failure",      "Orgs with redundant hardware"),
    "gatewayDown":           ("Wireless Gateway Offline",  "Orgs with wireless"),
    "cellularUpDown":        ("Cellular Uplink Changed",   "Orgs with cellular failover"),
    "ampMalwareDetected":    ("AMP Malware Detected",      "All orgs with AMP enabled"),
    "dhcpNoLeases":          ("DHCP Pool Exhausted",       "All orgs"),
}

def org_header_footer(canvas, doc, org_name: str):
    canvas.saveState()
    w, h = letter

    canvas.setFillColor(NAVY)
    canvas.rect(0, h - 0.45 * inch, w, 0.45 * inch, fill=True, stroke=False)
    canvas.setStrokeColor(RED)
    canvas.setLineWidth(2)
    canvas.line(0, h - 0.47 * inch, w, h - 0.47 * inch)

    if os.path.exists(LOGO_PATH):
        try:
            canvas.drawImage(LOGO_PATH,
                0.3 * inch, h - 0.41 * inch,
                width=1.6 * inch, height=0.32 * inch,
                preserveAspectRatio=True, mask="auto")
        except Exception:
            pass

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(WHITE)
    canvas.drawRightString(w - 0.4 * inch, h - 0.28 * inch,
        f"<ORG_NAME>  |  {org_name}  |  CONFIDENTIAL")

    canvas.setStrokeColor(MID_GRAY)
    canvas.setLineWidth(0.5)
    canvas.line(0.5 * inch, 0.45 * inch, w - 0.5 * inch, 0.45 * inch)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(DARK_GRAY)
    canvas.drawString(0.5 * inch, 0.3 * inch,
        f"<ORG_NAME>  |  Alert Status Report  |  Confidential and Proprietary")
    canvas.drawRightString(w - 0.5 * inch, 0.3 * inch, f"Page {doc.page}")

    canvas.restoreState()


def build_org_pdf(
    output_path:     str,
    org_name:        str,
    network_records: List[Dict],
    org_email_local: Dict[str, set],
    run_time:        datetime,
) -> None:

    S  = build_styles()
    W  = letter[0]
    story: List = []

    # ---- collect org-level summary stats ----
    total_alerts    = sum(len(n["alerts"]) for n in network_records)
    enabled_count   = sum(1 for n in network_records for a in n["alerts"] if a["enabled"])
    disabled_count  = total_alerts - enabled_count
    networks_count  = len(network_records)

    # baseline compliance: for each baseline alert, is it enabled with email on any network?
    # status: "OK" = enabled + email, "NO_EMAIL" = enabled but no email, "OFF" = disabled/missing
    baseline_status: Dict[str, str] = {}
    for bid in BASELINE_IDS:
        has_enabled_email = any(
            a["enabled"] and a["emails"]
            for n in network_records
            for a in n["alerts"]
            if a["type"] == bid
        )
        has_enabled_no_email = any(
            a["enabled"] and not a["emails"]
            for n in network_records
            for a in n["alerts"]
            if a["type"] == bid
        )
        if has_enabled_email:
            baseline_status[bid] = "OK"
        elif has_enabled_no_email:
            baseline_status[bid] = "NO_EMAIL"
        else:
            baseline_status[bid] = "OFF"

    ok_count      = sum(1 for v in baseline_status.values() if v == "OK")
    gap_count     = sum(1 for v in baseline_status.values() if v != "OK")

    # ---- COVER ----
    story.append(Spacer(1, 0.5 * inch))

    if os.path.exists(LOGO_PATH):
        try:
            story.append(Image(LOGO_PATH, width=2.2 * inch, height=0.7 * inch))
        except Exception:
            story.append(Spacer(1, 0.7 * inch))
    else:
        story.append(Spacer(1, 0.7 * inch))

    story.append(Spacer(1, 0.25 * inch))
    story.append(HRFlowable(width="100%", thickness=3, color=RED, spaceAfter=16))
    story.append(Paragraph("Alert Status Report", S["cover_title_line"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph(org_name, S["cover_org"]))
    story.append(HRFlowable(width="100%", thickness=1, color=MID_GRAY, spaceAfter=14))
    story.append(Spacer(1, 0.1 * inch))

    stat_t = Table([[
        Paragraph(f"{networks_count}\nNetworks",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=NAVY, alignment=TA_CENTER, leading=24)),
        Paragraph(f"{total_alerts}\nAlert Types",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=NAVY, alignment=TA_CENTER, leading=24)),
        Paragraph(f"{enabled_count}\nEnabled",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=NAVY, alignment=TA_CENTER, leading=24)),
        Paragraph(f"{ok_count}/{len(BASELINE_IDS)}\nBaseline Met",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=GREEN if ok_count == len(BASELINE_IDS) else RED,
                           alignment=TA_CENTER, leading=24)),
        Paragraph(f"{len(org_email_local)}\nEmail Addresses",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=NAVY, alignment=TA_CENTER, leading=24)),
    ]], colWidths=[1.5 * inch] * 5)
    stat_t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 14),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
        ("GRID",          (0, 0), (-1, -1), 0.5, MID_GRAY),
        ("BOX",           (0, 0), (-1, -1), 1, MID_GRAY),
    ]))
    story.append(stat_t)
    story.append(Spacer(1, 0.2 * inch))

    meta_t = Table([
        ["Generated",    run_time.strftime("%B %d, %Y  %H:%M UTC")],
        ["Organization", org_name],
        ["Report Type",  "Per-Organization Alert Status"],
        ["Classification", "Confidential -- Internal Use Only"],
    ], colWidths=[1.8 * inch, 5.7 * inch])
    meta_t.setStyle(TableStyle([
        ("FONTSIZE",      (0, 0), (-1, -1), 9),
        ("FONTNAME",      (0, 0), (0, -1),  "Helvetica-Bold"),
        ("FONTNAME",      (1, 0), (1, -1),  "Helvetica"),
        ("TEXTCOLOR",     (0, 0), (0, -1),  DARK_GRAY),
        ("ROWBACKGROUNDS",(0, 0), (-1, -1), [WHITE, LIGHT_GRAY]),
        ("GRID",          (0, 0), (-1, -1), 0.5, MID_GRAY),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
    ]))
    story.append(meta_t)
    story.append(Spacer(1, 0.3 * inch))
    story.append(HRFlowable(width="100%", thickness=1, color=MID_GRAY, spaceAfter=8))
    story.append(Paragraph(
        "Prepared by <ORG_NAME>  |  Confidential and Proprietary  |  For Authorized Distribution Only",
        ParagraphStyle("cf", fontName="Helvetica", fontSize=8,
                       textColor=DARK_GRAY, alignment=TA_CENTER)
    ))
    story.append(PageBreak())

    # ---- SECTION 01: Baseline Compliance ----
    story += section_banner("Recommended Alert Baseline -- Compliance Status", S, "01")
    story.append(Paragraph(
        "Status of each recommended alert type for this organization. "
        "OK means the alert is enabled with at least one email destination configured. "
        "NO EMAIL means the alert is enabled but has no email destination -- "
        "no ticket will be created when it fires. "
        "OFF means the alert is disabled or not present on any network.",
        S["body"]
    ))
    story.append(Spacer(1, 8))

    bl_data = [[
        Paragraph("Alert Type ID",  S["table_hdr_left"]),
        Paragraph("Human Name",     S["table_hdr_left"]),
        Paragraph("Applies To",     S["table_hdr_left"]),
        Paragraph("Status",         S["table_hdr"]),
    ]]

    for bid in BASELINE_IDS:
        human, applies = BASELINE_META.get(bid, (bid, ""))
        status         = baseline_status.get(bid, "OFF")

        if status == "OK":
            status_para = Paragraph('<font color="#1A7A4A"><b>OK</b></font>', S["cell_center"])
        elif status == "NO_EMAIL":
            status_para = Paragraph('<font color="#D97706"><b>NO EMAIL</b></font>', S["cell_center"])
        else:
            status_para = Paragraph('<font color="#C8102E"><b>OFF</b></font>', S["cell_center"])

        bl_data.append([
            Paragraph(bid,     S["cell_bold"]),
            Paragraph(human,   S["cell"]),
            Paragraph(applies, S["cell"]),
            status_para,
        ])

    bl_t = Table(bl_data,
        colWidths=[1.8*inch, 1.6*inch, 2.3*inch, 1.8*inch],
        repeatRows=1)
    bl_t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR",     (0, 0), (-1, 0), WHITE),
        ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0), 8),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 5),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 5),
        ("GRID",          (0, 0), (-1, -1), 0.4, MID_GRAY),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
        ("VALIGN",        (0, 0), (-1, -1), "TOP"),
        ("LINEAFTER",     (0, 0), (0, -1), 2, RED),
    ]))
    story.append(bl_t)
    story.append(PageBreak())

    # ---- SECTION 02: Network-by-Network Alert Status ----
    story += section_banner("Network Alert Configuration", S, "02")
    story.append(Paragraph(
        "Every alert type configured on each network for this organization. "
        "Sorted CRITICAL then IMPORTANT then INFORMATIONAL. "
        "All configured email destinations are shown.",
        S["body"]
    ))
    story.append(Spacer(1, 8))

    for net in network_records:
        net_name = net["network_name"]
        alerts   = net["alerts"]

        net_hdr = Table(
            [[Paragraph(f"  {net_name}  ({len(alerts)} alert types)", S["subsection"])]],
            colWidths=[7.5 * inch]
        )
        net_hdr.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW",     (0, 0), (-1, 0),  1.5, RED),
        ]))
        story.append(net_hdr)
        story.append(Spacer(1, 4))

        if not alerts:
            story.append(Paragraph("  No alerts configured on this network.", S["small"]))
            story.append(Spacer(1, 8))
            continue

        net_data = [[
            Paragraph("Alert Type ID",   S["table_hdr_left"]),
            Paragraph("Human Name",      S["table_hdr_left"]),
            Paragraph("Priority",        S["table_hdr"]),
            Paragraph("Status",          S["table_hdr"]),
            Paragraph("Email Destinations", S["table_hdr_left"]),
        ]]

        for a in alerts:
            pc     = PRIORITY_COLOR.get(a["priority"], DARK_GRAY).hexval()
            status = "ON" if a["enabled"] else "OFF"
            s_col  = "#1A7A4A" if a["enabled"] else "#C8102E"
            emails_str = ", ".join(a["emails"]) if a["emails"] else "none"

            net_data.append([
                Paragraph(a["type"],   S["cell_bold"]),
                Paragraph(a["human"],  S["cell"]),
                Paragraph(f'<font color="{pc}"><b>{a["priority"]}</b></font>',
                          S["cell_center"]),
                Paragraph(f'<font color="{s_col}"><b>{status}</b></font>',
                          S["cell_center"]),
                Paragraph(emails_str,  S["cell"]),
            ])

        story.append(std_table(net_data,
            [1.7*inch, 1.6*inch, 1.0*inch, 0.6*inch, 2.6*inch]))
        story.append(Spacer(1, 14))

    story.append(PageBreak())

    # ---- SECTION 03: Email Address Index for this org ----
    story += section_banner("Email Addresses Configured -- This Organization", S, "03")
    story.append(Paragraph(
        "All unique email addresses configured on alert destinations for this organization, "
        "and which alert types each address receives.",
        S["body"]
    ))
    story.append(Spacer(1, 8))

    if org_email_local:
        em_data = [[
            Paragraph("Email Address",  S["table_hdr_left"]),
            Paragraph("Alert Types Receiving Notifications", S["table_hdr_left"]),
        ]]
        for address in sorted(org_email_local.keys()):
            alert_list = ", ".join(sorted(
                org_email_local[address],
                key=lambda t: (PRIORITY_ORDER.get(get_priority(t), 2), t)
            ))
            em_data.append([
                Paragraph(address,    S["cell_bold"]),
                Paragraph(alert_list, S["cell"]),
            ])
        story.append(std_table(em_data, [2.8 * inch, 4.7 * inch]))
    else:
        story.append(Paragraph(
            "No email addresses are configured on any alert for this organization. "
            "This organization will not receive any alert notifications.",
            ParagraphStyle("warn", fontName="Helvetica-Bold", fontSize=9, textColor=RED)
        ))

    # ---- BUILD ----
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=0.5 * inch,
        rightMargin=0.5 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"Alert Status Report -- {org_name}",
        author="<ORG_NAME>",
    )
    doc.build(
        story,
        onFirstPage=lambda c, d: None,
        onLaterPages=lambda c, d: org_header_footer(c, d, org_name),
    )


# ==========================================================
# STEP 1: FETCH ALERT LIBRARY
# ==========================================================

os.makedirs(LOG_ROOT, exist_ok=True)
run_time = datetime.now(timezone.utc)

print("Fetching organizations...")
orgs = dashboard.organizations.getOrganizations()
print(f"  Found {len(orgs)} organizations\n")

library_org_id:   Optional[str] = None
library_org_name: Optional[str] = None

for org in orgs:
    try:
        dashboard.organizations.getOrganizationNetworks(org["id"])
        library_org_id   = org["id"]
        library_org_name = org["name"].strip()
        print(f"  Using '{library_org_name}' for alert type library query")
        break
    except meraki.exceptions.APIError:
        continue

if not library_org_id:
    raise Exception("No licensed org found.")

library:       Dict[Optional[str], List[Dict]] = {}
id_to_human:   Dict[str, str]                  = {}
id_to_product: Dict[str, List[str]]            = defaultdict(list)

print("\nFetching Meraki alert type library...")

for pt in PRODUCT_TYPES:
    label = PRODUCT_LABELS[pt]
    try:
        if pt is None:
            rows = dashboard.organizations.getOrganizationWebhooksAlertTypes(library_org_id)
        else:
            rows = dashboard.organizations.getOrganizationWebhooksAlertTypes(
                library_org_id, productType=pt)
    except meraki.exceptions.APIError as e:
        print(f"  [ERR] {label} -- {e}")
        library[pt] = []
        continue

    entries = []
    for r in rows:
        atid    = r.get("alertTypeId", "")
        athuman = r.get("alertType", atid)
        if atid:
            id_to_human[atid] = athuman
            if label not in id_to_product[atid]:
                id_to_product[atid].append(label)
            entries.append({
                "alertTypeId": atid,
                "alertType":   athuman,
                "priority":    get_priority(atid),
            })

    entries.sort(key=lambda e: (PRIORITY_ORDER.get(e["priority"], 2), e["alertTypeId"]))
    library[pt] = entries
    print(f"  {label:<35} {len(entries):>3} alert types")

# ==========================================================
# STEP 2: PER-NETWORK INVENTORY
# ==========================================================

alert_catalog: Dict[str, Dict] = defaultdict(lambda: {
    "enabled_count":      0,
    "disabled_count":     0,
    "seen_in_orgs":       set(),
    "orgs_with_email":    defaultdict(set),
    "orgs_without_email": defaultdict(set),
    "orgs_disabled":      defaultdict(set),
})

# email_index[address] = { "orgs": set, "alert_types": set }
email_index: Dict[str, Dict] = defaultdict(lambda: {
    "orgs":        set(),
    "alert_types": set(),
})

org_errors:     List[str] = []
network_errors: List[str] = []

print("\nCollecting per-network alert configurations...")

for org in orgs:

    org_id   = org["id"]
    org_name = org["name"].strip()
    print(f"\n  ORG: {org_name}")

    try:
        networks = dashboard.organizations.getOrganizationNetworks(org_id)
    except meraki.exceptions.APIError as e:
        if "licensed Meraki devices only" in str(e):
            print(f"    [SKIP] Unlicensed organization")
            org_errors.append(f"{org_name} | SKIPPED | UnlicensedOrganization")
        else:
            print(f"    [ERR] {e}")
            org_errors.append(f"{org_name} | ERROR | {e}")
        continue

    org_dir       = os.path.join(LOG_ROOT, org_name)
    write_org_log = os.path.isdir(org_dir)

    per_org_lines: List[str] = []
    per_org_lines.append("=" * 72)
    per_org_lines.append(f"  ALERT STATUS: {org_name}")
    per_org_lines.append(f"  Generated   : {run_time.isoformat()}Z")
    per_org_lines.append("=" * 72)
    per_org_lines.append("")

    # per-org PDF data: list of { network_name, alerts: [{type,enabled,emails,priority,human}] }
    org_network_records: List[Dict] = []
    org_email_local: Dict[str, set] = defaultdict(set)  # email -> alert types for this org

    for network in networks:

        network_id   = network["id"]
        network_name = network["name"]

        try:
            alert_settings = dashboard.networks.getNetworkAlertsSettings(network_id)
        except meraki.exceptions.APIError as e:
            print(f"      [ERR] {network_name} -- {e}")
            network_errors.append(f"{org_name} | {network_name} | {e}")
            continue

        alerts = alert_settings.get("alerts", [])
        sorted_alerts = sorted(alerts,
            key=lambda a: (
                PRIORITY_ORDER.get(get_priority(a.get("type", "unknown")), 2),
                a.get("type", "")
            ))

        per_org_lines.append(f"  NETWORK: {network_name}")
        per_org_lines.append("  " + "-" * 60)

        net_record = {"network_name": network_name, "alerts": []}

        for alert in sorted_alerts:

            atype   = alert.get("type", "unknown")
            enabled = alert.get("enabled", False)
            dests   = alert.get("alertDestinations", {})

            emails      = [e.lower() for e in dests.get("emails", [])]
            has_webhook = bool(dests.get("httpServerIds", []))
            all_admins  = dests.get("allAdmins", False)
            has_email   = bool(emails)

            dest_parts: List[str] = []
            if all_admins:   dest_parts.append("allAdmins")
            if emails:       dest_parts.append("emails:" + ";".join(emails))
            if has_webhook:  dest_parts.append("webhook")
            dest_str = ", ".join(dest_parts) if dest_parts else "none"

            status   = "ON " if enabled else "OFF"
            priority = get_priority(atype)
            human    = id_to_human.get(atype, atype)

            per_org_lines.append(
                f"    [{status}] [{priority:<13}] {atype:<40} {human:<40} -> {dest_str}"
            )

            cat = alert_catalog[atype]
            cat["seen_in_orgs"].add(org_name)

            if enabled:
                cat["enabled_count"] += 1
                if has_email:
                    for em in emails:
                        cat["orgs_with_email"][org_name].add(em)
                        email_index[em]["orgs"].add(org_name)
                        email_index[em]["alert_types"].add(atype)
                        org_email_local[em].add(atype)
                else:
                    cat["orgs_without_email"][org_name].add(network_name)
            else:
                cat["disabled_count"] += 1
                cat["orgs_disabled"][org_name].add(network_name)

            net_record["alerts"].append({
                "type":     atype,
                "human":    human,
                "enabled":  enabled,
                "emails":   emails,
                "priority": priority,
                "dest_str": dest_str,
            })

        org_network_records.append(net_record)
        per_org_lines.append("")
        print(f"    {network_name}: {len(alerts)} alert types")

    if write_org_log:
        safe_name = safe_org_filename(org_name)

        org_log = os.path.join(org_dir, f"{safe_name}_alert_status.txt")
        with open(org_log, "w", encoding="utf-8") as f:
            f.write("\n".join(per_org_lines))
        print(f"    -> Wrote {org_log}")

        org_pdf = os.path.join(org_dir, f"{safe_name}_alert_status.pdf")
        build_org_pdf(
            output_path      = org_pdf,
            org_name         = org_name,
            network_records  = org_network_records,
            org_email_local  = org_email_local,
            run_time         = run_time,
        )
        print(f"    -> Wrote {org_pdf}")
    else:
        print(f"    -> No org folder -- per-org files skipped")

# ==========================================================
# STEP 3: BUILD PDF
# ==========================================================

all_library_ids: Set[str] = {
    e["alertTypeId"]
    for entries in library.values()
    for e in entries
}

types_with_any_email = {
    atype for atype, data in alert_catalog.items()
    if data["orgs_with_email"]
}

S    = build_styles()
W    = letter[0]
story: List = []

# ------ COVER PAGE -----------------------------------------------------------
story.append(Spacer(1, 0.5 * inch))

if os.path.exists(LOGO_PATH):
    try:
        story.append(Image(LOGO_PATH, width=2.2 * inch, height=0.7 * inch))
    except Exception:
        story.append(Spacer(1, 0.7 * inch))
else:
    story.append(Spacer(1, 0.7 * inch))

story.append(Spacer(1, 0.25 * inch))
story.append(HRFlowable(width="100%", thickness=3, color=RED, spaceAfter=16))

story.append(Paragraph("Meraki Alert Type", S["cover_title_line"]))
story.append(Paragraph("Master Catalog",    S["cover_title_line"]))
story.append(Spacer(1, 8))
story.append(Paragraph(
    "<ORG_NAME>  --  Meraki Alert Configuration Inventory",
    S["cover_org"]
))
story.append(HRFlowable(width="100%", thickness=1, color=MID_GRAY, spaceAfter=14))
story.append(Spacer(1, 0.1 * inch))

stat_t = Table([[
    Paragraph(f"{len(all_library_ids)}\nLibrary Types",
        ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                       textColor=NAVY, alignment=TA_CENTER, leading=24)),
    Paragraph(f"{len(alert_catalog)}\nConfigured Types",
        ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                       textColor=NAVY, alignment=TA_CENTER, leading=24)),
    Paragraph(f"{len(types_with_any_email)}\nTypes With Email",
        ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                       textColor=NAVY, alignment=TA_CENTER, leading=24)),
    Paragraph(f"{len(orgs)}\nOrganizations",
        ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                       textColor=NAVY, alignment=TA_CENTER, leading=24)),
    Paragraph(f"{len(org_errors)}\nSkipped (Unlicensed)",
        ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                       textColor=RED, alignment=TA_CENTER, leading=24)),
]], colWidths=[1.5 * inch] * 5)
stat_t.setStyle(TableStyle([
    ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
    ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
    ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ("TOPPADDING",    (0, 0), (-1, -1), 14),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
    ("GRID",          (0, 0), (-1, -1), 0.5, MID_GRAY),
    ("BOX",           (0, 0), (-1, -1), 1, MID_GRAY),
]))
story.append(stat_t)
story.append(Spacer(1, 0.2 * inch))

meta_data = [
    ["Generated",      run_time.strftime("%B %d, %Y  %H:%M UTC")],
    ["Library Source", library_org_name],
    ["Report Type",    "Alert Configuration Inventory"],
    ["Classification", "Confidential -- Internal Use Only"],
]
meta_t = Table(meta_data, colWidths=[1.8 * inch, 5.7 * inch])
meta_t.setStyle(TableStyle([
    ("FONTSIZE",      (0, 0), (-1, -1), 9),
    ("FONTNAME",      (0, 0), (0, -1),  "Helvetica-Bold"),
    ("FONTNAME",      (1, 0), (1, -1),  "Helvetica"),
    ("TEXTCOLOR",     (0, 0), (0, -1),  DARK_GRAY),
    ("ROWBACKGROUNDS",(0, 0), (-1, -1), [WHITE, LIGHT_GRAY]),
    ("GRID",          (0, 0), (-1, -1), 0.5, MID_GRAY),
    ("TOPPADDING",    (0, 0), (-1, -1), 5),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ("LEFTPADDING",   (0, 0), (-1, -1), 8),
]))
story.append(meta_t)
story.append(Spacer(1, 0.3 * inch))
story.append(HRFlowable(width="100%", thickness=1, color=MID_GRAY, spaceAfter=8))
story.append(Paragraph(
    "Prepared by <ORG_NAME>  |  Confidential and Proprietary  |  For Authorized Distribution Only",
    ParagraphStyle("cf", fontName="Helvetica", fontSize=8,
                   textColor=DARK_GRAY, alignment=TA_CENTER)
))
story.append(PageBreak())

# ==========================================================
# MASTER PDF SECTIONS  (order: 4 5 1 6 2 7 3)
# 01 - Email Address Index
# 02 - Quick Reference
# 03 - Library by Product Type
# 04 - Unconfigured Types
# 05 - Recommended Alert Baseline
# 06 - Collection Errors
# 07 - Email Gap Analysis
# ==========================================================

# Build each section into its own list, then append in order.

# ---- sec_library: Alert Library by Product Type (old 1) --------------------
sec_library = []
sec_library += section_banner("Alert Type Library -- By Product Type", S, "03")
sec_library.append(Paragraph(
    "Authoritative Meraki alert type catalog retrieved via getOrganizationWebhooksAlertTypes. "
    "Each product type block lists alert types available for that device class. "
    "An alert type may appear in multiple product blocks. "
    "Sorted CRITICAL then IMPORTANT then INFORMATIONAL within each block.",
    S["body"]
))
sec_library.append(Spacer(1, 8))

for pt in PRODUCT_TYPES:
    label   = PRODUCT_LABELS[pt]
    entries = library.get(pt, [])

    hdr_t = Table([[Paragraph(f"  {label}  ({len(entries)} types)", S["subsection"])]],
                  colWidths=[7.5 * inch])
    hdr_t.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, -1), LIGHT_GRAY),
        ("LEFTPADDING",  (0, 0), (-1, -1), 8),
        ("TOPPADDING",   (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
        ("LINEBELOW",    (0, 0), (-1, 0),  1.5, RED),
    ]))
    sec_library.append(hdr_t)
    sec_library.append(Spacer(1, 4))

    if not entries:
        sec_library.append(Paragraph("  No types returned for this product.", S["small"]))
        sec_library.append(Spacer(1, 6))
        continue

    tdata = [[
        Paragraph("Alert Type ID", S["table_hdr_left"]),
        Paragraph("Human Name",    S["table_hdr_left"]),
        Paragraph("Priority",      S["table_hdr"]),
    ]]
    for e in entries:
        pc = PRIORITY_COLOR.get(e["priority"], DARK_GRAY).hexval()
        tdata.append([
            Paragraph(e["alertTypeId"], S["cell"]),
            Paragraph(e["alertType"],   S["cell"]),
            Paragraph(f'<font color="{pc}"><b>{e["priority"]}</b></font>',
                      S["cell_center"]),
        ])
    sec_library.append(std_table(tdata, [2.6 * inch, 3.5 * inch, 1.4 * inch]))
    sec_library.append(Spacer(1, 14))

story.append(PageBreak())

# ---- sec_baseline: Recommended Alert Baseline (old 2) ----------------------
sec_baseline = []
sec_baseline += section_banner("Recommended Alert Baseline -- All Organizations", S, "05")
sec_baseline.append(Paragraph(
    "The following alert types represent the minimum recommended configuration for every "
    "organization regardless of size. Each should be enabled with helpdesk@<ORG_DOMAIN> "
    "as an email destination so that a <TICKETING_SYSTEM> ticket is created automatically. "
    "Existing destinations (PagerDuty, NOC inboxes, etc.) should be preserved -- "
    "this standard adds to them, it does not replace them.",
    S["body"]
))
sec_baseline.append(Spacer(1, 4))
sec_baseline.append(Paragraph(
    "Note on alert timing: Meraki alert delivery is event-driven, not timer-based. "
    "When a device goes offline the Meraki cloud detects it within approximately 2-5 minutes "
    "based on its internal polling cycle and fires the alert immediately. "
    "There is no configurable delay field in the API -- enabling the alert IS the configuration. "
    "For applianceDown this means a helpdesk ticket is created within minutes of an MX going dark.",
    S["small"]
))
sec_baseline.append(Spacer(1, 10))

# Baseline definition table
BASELINE = [
    # (alertTypeId, human name, applies to, rationale, ticket worthy)
    ("applianceDown",         "Appliance Went Down",
     "All orgs (MX / vMX)",
     "Firewall or SD-WAN appliance is unreachable. Complete outage for all users at that site. "
     "Immediate ticket required. Meraki fires this within ~2-5 minutes of device going dark.",
     "YES"),
    ("vpnConnectivityChange", "VPN Connectivity Changed",
     "All orgs with site-to-site VPN",
     "Branch lost connectivity to hub or peer site. Users at that location cannot reach shared "
     "resources. Ticket required even if failover is working -- root cause must be confirmed.",
     "YES"),
    ("failoverEvent",         "WAN Failover Occurred",
     "All orgs with dual WAN",
     "Primary WAN failed and traffic shifted to backup. The network is still up but on a "
     "degraded link. Ticket required to track the event and confirm primary recovery.",
     "YES"),
    ("rogueDhcp",             "Rogue DHCP Server Detected",
     "All orgs",
     "An unauthorized DHCP server appeared on the network. This is an active security event -- "
     "a rogue device is handing out IP addresses. Immediate investigation required.",
     "YES"),
    ("switchDown",            "Switch Went Offline",
     "Orgs with managed switches (MS / Catalyst)",
     "A managed switch is unreachable. All devices connected to that switch lose network access. "
     "Immediate ticket required for physical intervention or replacement.",
     "YES"),
    ("powerSupplyDown",       "Power Supply Failure",
     "Orgs with redundant hardware",
     "A redundant power supply failed. Device is running on single PSU. Hardware replacement "
     "needed before the remaining PSU fails and causes a full outage.",
     "YES"),
    ("gatewayDown",           "Wireless Gateway Offline",
     "Orgs with wireless (MR / Catalyst AP)",
     "The root AP or wireless gateway is offline. Wireless connectivity is lost or severely "
     "degraded across the affected area. Ticket required.",
     "YES"),
    ("cellularUpDown",        "Cellular Uplink Changed",
     "Orgs with cellular failover (MG or MX + cellular)",
     "Cellular uplink changed state. If primary WAN also failed, this confirms whether the "
     "failover path is working. Critical for remote sites with no alternate connectivity.",
     "YES"),
    ("ampMalwareDetected",    "AMP Malware Detected",
     "All orgs with AMP enabled",
     "Advanced Malware Protection identified malware on the network. Security review workflow "
     "should be triggered. Recommend routing to both helpdesk and a security inbox.",
     "YES"),
    ("dhcpNoLeases",          "DHCP Pool Exhausted",
     "All orgs",
     "DHCP server has no remaining leases. New devices cannot obtain an IP address. "
     "Users will begin losing connectivity. Ticket required to investigate scope expansion "
     "or rogue device consuming leases.",
     "YES"),
]

baseline_data = [[
    Paragraph("Alert Type ID",    S["table_hdr_left"]),
    Paragraph("Human Name",       S["table_hdr_left"]),
    Paragraph("Applies To",       S["table_hdr_left"]),
    Paragraph("Rationale",        S["table_hdr_left"]),
    Paragraph("Ticket",           S["table_hdr"]),
]]

for atid, human, applies, rationale, ticket in BASELINE:
    baseline_data.append([
        Paragraph(atid,      S["cell_bold"]),
        Paragraph(human,     S["cell"]),
        Paragraph(applies,   S["cell"]),
        Paragraph(rationale, S["cell"]),
        Paragraph(f'<font color="#1A7A4A"><b>{ticket}</b></font>', S["cell_center"]),
    ])

baseline_t = Table(baseline_data,
    colWidths=[1.55*inch, 1.2*inch, 1.25*inch, 2.75*inch, 0.55*inch],
    repeatRows=1)
baseline_t.setStyle(TableStyle([
    ("BACKGROUND",    (0, 0), (-1, 0), NAVY),
    ("TEXTCOLOR",     (0, 0), (-1, 0), WHITE),
    ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
    ("FONTSIZE",      (0, 0), (-1, 0), 8),
    ("TOPPADDING",    (0, 0), (-1, -1), 4),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ("LEFTPADDING",   (0, 0), (-1, -1), 5),
    ("RIGHTPADDING",  (0, 0), (-1, -1), 5),
    ("GRID",          (0, 0), (-1, -1), 0.4, MID_GRAY),
    ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
    ("VALIGN",        (0, 0), (-1, -1), "TOP"),
    ("LINEAFTER",     (0, 0), (0, -1), 2, RED),
]))
sec_baseline.append(baseline_t)
sec_baseline.append(Spacer(1, 8))
sec_baseline.append(Paragraph(
    "The gap analysis in Section 07 shows which organizations are currently missing "
    "email destinations on these alert types. The remediation script (separate from this "
    "inventory) will use this standard to enforce configuration across all organizations.",
    S["small"]
))

# ---- sec_gap: Email Gap Analysis (old 3) ------------------------------------
sec_gap = []
sec_gap += section_banner("Email Configuration Gap Analysis", S, "07")
sec_gap.append(Paragraph(
    "Only alert types that have email configured on at least one network are shown. "
    "For each alert type, organizations are grouped as: "
    "HAVE EMAIL (email destination set -- all addresses shown), "
    "ENABLED / NO EMAIL (alert is active but no email destination configured), or "
    "DISABLED (alert is turned off entirely for that organization).",
    S["body"]
))
sec_gap.append(Spacer(1, 10))

sorted_email_types = sorted(
    types_with_any_email,
    key=lambda t: (PRIORITY_ORDER.get(get_priority(t), 2), t)
)

for atype in sorted_email_types:

    data     = alert_catalog[atype]
    priority = get_priority(atype)
    human    = id_to_human.get(atype, atype)
    products = ", ".join(id_to_product.get(atype, ["Unknown"]))
    pc       = PRIORITY_COLOR.get(priority, DARK_GRAY).hexval()

    with_email    = data["orgs_with_email"]
    without_email = data["orgs_without_email"]
    disabled_orgs = data["orgs_disabled"]
    total         = data["enabled_count"] + data["disabled_count"]
    pct           = int(data["enabled_count"] / total * 100) if total else 0

    hdr_row = Table([[
        Paragraph(f'<font color="{pc}"><b>{priority}</b></font>', S["cell_bold"]),
        Paragraph(f'<b>{atype}</b>',  S["cell_bold"]),
        Paragraph(human,              S["cell"]),
        Paragraph(products,           S["small"]),
        Paragraph(
            f'Enabled {data["enabled_count"]}/{total} ({pct}%)  |  '
            f'Email: {len(with_email)} org(s)  |  '
            f'Gap: {len(without_email)} org(s)',
            S["small"]
        ),
    ]], colWidths=[0.9*inch, 1.8*inch, 1.8*inch, 1.5*inch, 1.5*inch])
    hdr_row.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW",     (0, 0), (-1, 0),  0.5, MID_GRAY),
    ]))

    detail_rows = []

    if with_email:
        detail_rows.append([
            Paragraph("[HAVE EMAIL]", S["have_email"]),
            Paragraph(f"{len(with_email)} organization(s) -- all configured addresses shown below", S["small"]),
        ])
        for org_name in sorted(with_email):
            email_list = ", ".join(sorted(with_email[org_name]))
            detail_rows.append([
                Paragraph(f"  + {org_name}", S["cell"]),
                Paragraph(email_list, S["have_email"]),
            ])

    if without_email:
        detail_rows.append([
            Paragraph("[ENABLED -- NO EMAIL]", S["no_email"]),
            Paragraph(f"{len(without_email)} organization(s) have alert enabled but no email destination", S["small"]),
        ])
        for org_name in sorted(without_email):
            nets = ", ".join(sorted(without_email[org_name]))
            detail_rows.append([
                Paragraph(f"  ! {org_name}", S["cell"]),
                Paragraph(f"Networks: {nets}", S["disabled_style"]),
            ])

    if disabled_orgs:
        disabled_list = sorted(disabled_orgs) if isinstance(disabled_orgs, set) \
                        else sorted(disabled_orgs.keys())
        detail_rows.append([
            Paragraph("[DISABLED]", S["disabled_style"]),
            Paragraph(f"{len(disabled_list)} organization(s) have this alert disabled", S["small"]),
        ])
        for org_name in disabled_list:
            detail_rows.append([
                Paragraph(f"  - {org_name}", S["disabled_style"]),
                Paragraph("", S["disabled_style"]),
            ])

    if detail_rows:
        detail_t = Table(detail_rows, colWidths=[3.0 * inch, 4.5 * inch])
        detail_t.setStyle(TableStyle([
            ("LEFTPADDING",   (0, 0), (-1, -1), 10),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 6),
            ("TOPPADDING",    (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ("BACKGROUND",    (0, 0), (-1, -1), WHITE),
            ("LINEBELOW",     (0, -1), (-1, -1), 0.5, MID_GRAY),
        ]))
        sec_gap.append(KeepTogether([hdr_row, detail_t, Spacer(1, 10)]))
    else:
        sec_gap.append(KeepTogether([hdr_row, Spacer(1, 6)]))

# ---- sec_email_index: Unique Email Address Index (old 4) --------------------
sec_email_index = []
sec_email_index += section_banner("Unique Email Addresses -- Alert Routing Index", S, "01")
sec_email_index.append(Paragraph(
    "Every unique email address found configured across all alert destinations in the environment. "
    "For each address: how many organizations use it, and which alert types it receives. "
    "Sorted alphabetically by address.",
    S["body"]
))
sec_email_index.append(Spacer(1, 8))

if email_index:
    for address in sorted(email_index.keys()):
        ei       = email_index[address]
        orgs_ct  = len(ei["orgs"])
        types_ct = len(ei["alert_types"])

        addr_hdr = Table([[
            Paragraph(address, S["cell_bold"]),
            Paragraph(
                f"{orgs_ct} org(s)  |  {types_ct} alert type(s)",
                S["small"]
            ),
        ]], colWidths=[4.5 * inch, 3.0 * inch])
        addr_hdr.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBELOW",     (0, 0), (-1, 0),  1, RED),
        ]))

        # Alert types this address receives, sorted by priority then name
        sorted_types = sorted(
            ei["alert_types"],
            key=lambda t: (PRIORITY_ORDER.get(get_priority(t), 2), t)
        )
        type_rows = []
        for atype in sorted_types:
            priority = get_priority(atype)
            human    = id_to_human.get(atype, atype)
            pc       = PRIORITY_COLOR.get(priority, DARK_GRAY).hexval()
            type_rows.append([
                Paragraph(f"  {atype}", S["cell"]),
                Paragraph(human, S["cell"]),
                Paragraph(f'<font color="{pc}"><b>{priority}</b></font>', S["cell_center"]),
            ])

        # Orgs using this address
        org_list = Paragraph(
            "Orgs: " + ", ".join(sorted(ei["orgs"])),
            S["small"]
        )

        if type_rows:
            types_t = Table(type_rows, colWidths=[2.5 * inch, 3.2 * inch, 1.8 * inch])
            types_t.setStyle(TableStyle([
                ("LEFTPADDING",   (0, 0), (-1, -1), 8),
                ("TOPPADDING",    (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("BACKGROUND",    (0, 0), (-1, -1), WHITE),
                ("LINEBELOW",     (0, -1), (-1, -1), 0.5, MID_GRAY),
                ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ]))
            sec_email_index.append(KeepTogether([
                addr_hdr,
                Spacer(1, 2),
                org_list,
                Spacer(1, 3),
                types_t,
                Spacer(1, 10),
            ]))
        else:
            sec_email_index.append(KeepTogether([addr_hdr, Spacer(1, 6)]))
else:
    sec_email_index.append(Paragraph(
        "No email addresses found configured on any alert in the environment.", S["body"]))

# ---- sec_qref: Quick Reference (old 5) -------------------------------------
sec_qref = []
sec_qref += section_banner("Quick Reference -- All Configured Alert Types", S, "02")
sec_qref.append(Paragraph(
    "All alert types observed across every network configuration, sorted by priority. "
    "Has Email indicates at least one network has an email destination configured for this alert type.",
    S["body"]
))
sec_qref.append(Spacer(1, 8))

qref_data = [[
    Paragraph("Alert Type ID",  S["table_hdr_left"]),
    Paragraph("Human Name",     S["table_hdr_left"]),
    Paragraph("Priority",       S["table_hdr"]),
    Paragraph("Enabled",        S["table_hdr"]),
    Paragraph("Disabled",       S["table_hdr"]),
    Paragraph("Orgs",           S["table_hdr"]),
    Paragraph("Has Email",      S["table_hdr"]),
]]

for atype in sorted(alert_catalog.keys(),
                    key=lambda t: (PRIORITY_ORDER.get(get_priority(t), 2), t)):
    d        = alert_catalog[atype]
    priority = get_priority(atype)
    pc       = PRIORITY_COLOR.get(priority, DARK_GRAY).hexval()
    has_em   = bool(d["orgs_with_email"])
    human    = id_to_human.get(atype, atype)
    em_color = "#1A7A4A" if has_em else "#4A5568"
    em_txt   = "YES" if has_em else "no"

    qref_data.append([
        Paragraph(atype,  S["cell"]),
        Paragraph(human,  S["cell"]),
        Paragraph(f'<font color="{pc}"><b>{priority}</b></font>', S["cell_center"]),
        Paragraph(str(d["enabled_count"]),      S["cell_center"]),
        Paragraph(str(d["disabled_count"]),     S["cell_center"]),
        Paragraph(str(len(d["seen_in_orgs"])),  S["cell_center"]),
        Paragraph(f'<font color="{em_color}"><b>{em_txt}</b></font>', S["cell_center"]),
    ])

sec_qref.append(std_table(qref_data,
    [2.0*inch, 1.9*inch, 1.1*inch, 0.65*inch, 0.65*inch, 0.55*inch, 0.65*inch]))

# ---- sec_unconfigured: Unconfigured Types (old 6) ---------------------------
sec_unconfigured = []
sec_unconfigured += section_banner("Alert Types in Library -- Not Configured on Any Network", S, "04")
sec_unconfigured.append(Paragraph(
    "These alert types exist in Meraki's catalog but are absent from every network "
    "configuration in the environment. Evaluate these as candidates for the standard "
    "alert baseline rollout.",
    S["body"]
))
sec_unconfigured.append(Spacer(1, 8))

unconfigured = sorted(
    all_library_ids - set(alert_catalog.keys()),
    key=lambda t: (PRIORITY_ORDER.get(get_priority(t), 2), t)
)

if unconfigured:
    unc_data = [[
        Paragraph("Alert Type ID", S["table_hdr_left"]),
        Paragraph("Human Name",    S["table_hdr_left"]),
        Paragraph("Priority",      S["table_hdr"]),
        Paragraph("Device Type",   S["table_hdr_left"]),
    ]]
    for uid in unconfigured:
        human    = id_to_human.get(uid, uid)
        priority = get_priority(uid)
        pc       = PRIORITY_COLOR.get(priority, DARK_GRAY).hexval()
        products = ", ".join(id_to_product.get(uid, ["Unknown"]))
        unc_data.append([
            Paragraph(uid,      S["cell"]),
            Paragraph(human,    S["cell"]),
            Paragraph(f'<font color="{pc}"><b>{priority}</b></font>', S["cell_center"]),
            Paragraph(products, S["cell"]),
        ])
    sec_unconfigured.append(std_table(unc_data, [2.2*inch, 2.2*inch, 1.1*inch, 2.0*inch]))
else:
    sec_unconfigured.append(Paragraph(
        "All library types appear in at least one network configuration.", S["body"]))
sec_unconfigured.append(Spacer(1, 12))

# ---- sec_errors: Collection Errors (old 7) ----------------------------------
sec_errors = []
if org_errors or network_errors:
    sec_errors += section_banner("Collection Errors", S, "06")

    if org_errors:
        sec_errors.append(Paragraph("<b>Organization-Level Errors</b>", S["subsection"]))
        err_data = [[
            Paragraph("Organization", S["table_hdr_left"]),
            Paragraph("Reason",       S["table_hdr_left"]),
        ]]
        for e in org_errors:
            parts = e.split(" | ", 2)
            err_data.append([
                Paragraph(parts[0], S["cell"]),
                Paragraph(parts[2] if len(parts) > 2 else parts[-1], S["cell"]),
            ])
        sec_errors.append(std_table(err_data, [3.5 * inch, 4.0 * inch]))
        sec_errors.append(Spacer(1, 8))

    if network_errors:
        sec_errors.append(Paragraph("<b>Network-Level Errors</b>", S["subsection"]))
        nerr_data = [[
            Paragraph("Organization", S["table_hdr_left"]),
            Paragraph("Network",      S["table_hdr_left"]),
            Paragraph("Error",        S["table_hdr_left"]),
        ]]
        for e in network_errors:
            parts = e.split(" | ", 2)
            nerr_data.append([
                Paragraph(parts[0] if len(parts) > 0 else "", S["cell"]),
                Paragraph(parts[1] if len(parts) > 1 else "", S["cell"]),
                Paragraph(parts[2] if len(parts) > 2 else "", S["cell"]),
            ])
        sec_errors.append(std_table(nerr_data, [1.8*inch, 1.8*inch, 3.9*inch]))

# ==========================================================
# ASSEMBLE MASTER STORY: order is 4, 5, 1, 6, 2, 7, 3
# 01 - Email Address Index      (sec_email_index)
# 02 - Quick Reference          (sec_qref)
# 03 - Library by Product Type  (sec_library)
# 04 - Unconfigured Types       (sec_unconfigured)
# 05 - Recommended Baseline     (sec_baseline)
# 06 - Collection Errors        (sec_errors)
# 07 - Email Gap Analysis       (sec_gap)
# ==========================================================

story += sec_email_index
story.append(PageBreak())
story += sec_qref
story.append(PageBreak())
story += sec_library
story.append(PageBreak())
story += sec_unconfigured
story.append(PageBreak())
story += sec_baseline
story.append(PageBreak())
if sec_errors:
    story += sec_errors
    story.append(PageBreak())
story += sec_gap

# ------ BUILD ----------------------------------------------------------------
doc = SimpleDocTemplate(
    MASTER_PDF,
    pagesize=letter,
    leftMargin=0.5 * inch,
    rightMargin=0.5 * inch,
    topMargin=0.65 * inch,
    bottomMargin=0.65 * inch,
    title="Meraki Alert Type Master Catalog",
    author="<ORG_NAME>",
)

doc.build(
    story,
    onFirstPage=lambda c, d: None,
    onLaterPages=header_footer,
)

print(f"\n{'=' * 60}")
print(f"  PDF report    -> {MASTER_PDF}")
print(f"  Library types : {len(all_library_ids)}")
print(f"  Config types  : {len(alert_catalog)}")
print(f"  Email types   : {len(types_with_any_email)}")
print(f"  Org errors    : {len(org_errors)}")
print(f"{'=' * 60}")