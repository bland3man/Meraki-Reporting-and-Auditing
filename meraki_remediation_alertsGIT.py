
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

#!/usr/bin/env python3
"""
meraki_alert_remediation.py
<ORG_NAME> -- Meraki Alert Baseline Enforcement

Enforces the recommended alert baseline across all Meraki organizations.
For each baseline alert type on each network, ensures the alert is:
  - Enabled
  - Has the target email destination configured

Existing destinations (webhooks, other emails, allAdmins) are PRESERVED.
This script is ADDITIVE only -- it never removes anything.

DRY_RUN = True  (default) -- calculates changes, writes PDF, makes NO API calls.
DRY_RUN = False            -- applies changes, then writes remediated PDF.

OUTPUT per org (only if org folder exists under LOG_ROOT):
  C:\\LOGS\\Meraki\\{OrgName}\\{OrgName}_remediated.pdf
"""

import os
import re
import meraki
from datetime import datetime, timezone
from collections import defaultdict
from typing import Dict, List, Optional, Tuple
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether, Image
)

# ==========================================================
# CONFIG
# ==========================================================

API_KEY   = os.environ.get("MERAKI_API_KEY", "")
LOG_ROOT  = r"C:\LOGS\Meraki"
LOGO_PATH = r"C:\LOGS\Meraki\<ORG_NAME>Logo.png"

# Target email(s) -- all addresses in this list will be enforced on every baseline alert.
# Comment out any entry you do not want applied.
TARGET_EMAILS = [
    "helpdesk@<ORG_DOMAIN>",
    # "meraki@thinksecurenet.pagerduty.com",
]

# DRY_RUN: True = report only, no API writes. Set False to apply changes.
DRY_RUN = True

# Baseline alert types to enforce (matches Section 05 of the inventory report)
BASELINE_IDS = [
    "applianceDown",
    "vpnConnectivityChange",
    "failoverEvent",
    "rogueDhcp",
    "switchDown",
    "powerSupplyDown",
    "gatewayDown",
    "cellularUpDown",
    "ampMalwareDetected",
    "dhcpNoLeases",
]

BASELINE_HUMAN = {
    "applianceDown":         "Appliance Went Down",
    "vpnConnectivityChange": "VPN Connectivity Changed",
    "failoverEvent":         "WAN Failover Occurred",
    "rogueDhcp":             "Rogue DHCP Detected",
    "switchDown":            "Switch Went Offline",
    "powerSupplyDown":       "Power Supply Failure",
    "gatewayDown":           "Wireless Gateway Offline",
    "cellularUpDown":        "Cellular Uplink Changed",
    "ampMalwareDetected":    "AMP Malware Detected",
    "dhcpNoLeases":          "DHCP Pool Exhausted",
}

ALERT_PRIORITY = {
    "applianceDown":         "CRITICAL",
    "vpnConnectivityChange": "CRITICAL",
    "failoverEvent":         "CRITICAL",
    "rogueDhcp":             "CRITICAL",
    "switchDown":            "CRITICAL",
    "powerSupplyDown":       "CRITICAL",
    "gatewayDown":           "CRITICAL",
    "cellularUpDown":        "IMPORTANT",
    "ampMalwareDetected":    "CRITICAL",
    "dhcpNoLeases":          "CRITICAL",
}

# Action label display text
ACTION_LABEL = {
    "already_ok":             "Already OK",
    "email_added":            "Email Added",
    "enabled":                "Enabled",
    "enabled_and_email":      "Enabled + Email Added",
    "new_alert_added":        "New Alert Created",
}

# Action label colors
ACTION_COLOR = {
    "already_ok":        "#1A7A4A",  # green
    "email_added":       "#2B7BBD",  # blue
    "enabled":           "#D97706",  # amber
    "enabled_and_email": "#D97706",  # amber
    "new_alert_added":   "#C8102E",  # red (was not configured at all)
}

# ==========================================================
# BRAND PALETTE
# ==========================================================

NAVY        = colors.HexColor("#0D2340")
RED         = colors.HexColor("#C8102E")
LIGHT_GRAY  = colors.HexColor("#F4F6F9")
MID_GRAY    = colors.HexColor("#D0D4DC")
DARK_GRAY   = colors.HexColor("#4A5568")
WHITE       = colors.white
GREEN       = colors.HexColor("#1A7A4A")
AMBER       = colors.HexColor("#D97706")
BLUE        = colors.HexColor("#2B7BBD")
CRITICAL_C  = colors.HexColor("#C8102E")
IMPORTANT_C = colors.HexColor("#E05C1A")
INFO_C      = colors.HexColor("#2B7BBD")

PRIORITY_COLOR = {
    "CRITICAL":      CRITICAL_C,
    "IMPORTANT":     IMPORTANT_C,
    "INFORMATIONAL": INFO_C,
}
PRIORITY_ORDER = {"CRITICAL": 0, "IMPORTANT": 1, "INFORMATIONAL": 2}

# ==========================================================
# HELPERS
# ==========================================================

def get_priority(type_id: str) -> str:
    return ALERT_PRIORITY.get(type_id, "INFORMATIONAL")


def safe_org_filename(org_name: str) -> str:
    name = re.sub(r",", "", org_name)
    name = re.sub(r"(?i)\bLLC\b", "", name)
    name = re.sub(r"\s+", "_", name.strip())
    return re.sub(r"_+$", "", name)


def build_styles() -> Dict:
    return {
        "cover_title_line": ParagraphStyle("cover_title_line",
            fontName="Helvetica-Bold", fontSize=28,
            textColor=NAVY, spaceAfter=0, leading=34),
        "cover_org": ParagraphStyle("cover_org",
            fontName="Helvetica-Bold", fontSize=16,
            textColor=RED, spaceAfter=16),
        "section": ParagraphStyle("section",
            fontName="Helvetica-Bold", fontSize=12,
            textColor=WHITE, spaceAfter=0),
        "subsection": ParagraphStyle("subsection",
            fontName="Helvetica-Bold", fontSize=10,
            textColor=NAVY, spaceBefore=8, spaceAfter=4),
        "body": ParagraphStyle("body",
            fontName="Helvetica", fontSize=9,
            textColor=colors.black, spaceAfter=4, leading=14),
        "small": ParagraphStyle("small",
            fontName="Helvetica", fontSize=8,
            textColor=DARK_GRAY, spaceAfter=2, leading=12),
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


def yn_para(flag: bool, styles: Dict, na: bool = False) -> Paragraph:
    """Green YES / Red NO / Gray N/A cell paragraph."""
    if na:
        return Paragraph('<font color="#4A5568">N/A</font>', styles["cell_center"])
    if flag:
        return Paragraph('<font color="#1A7A4A"><b>YES</b></font>', styles["cell_center"])
    return Paragraph('<font color="#C8102E"><b>NO</b></font>', styles["cell_center"])


def remediation_header_footer(canvas, doc, org_name: str, dry_run: bool):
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

    tag = "DRY RUN -- NO CHANGES APPLIED" if dry_run else "CHANGES APPLIED"
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(WHITE)
    canvas.drawRightString(w - 0.4 * inch, h - 0.28 * inch,
        f"<ORG_NAME>  |  {org_name}  |  {tag}  |  CONFIDENTIAL")

    canvas.setStrokeColor(MID_GRAY)
    canvas.setLineWidth(0.5)
    canvas.line(0.5 * inch, 0.45 * inch, w - 0.5 * inch, 0.45 * inch)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(DARK_GRAY)
    canvas.drawString(0.5 * inch, 0.3 * inch,
        "<ORG_NAME>  |  Alert Baseline Remediation Report  |  Confidential and Proprietary")
    canvas.drawRightString(w - 0.5 * inch, 0.3 * inch, f"Page {doc.page}")

    canvas.restoreState()

# ==========================================================
# CORE REMEDIATION LOGIC
# ==========================================================

def remediate_network(
    dashboard,
    network_id:      str,
    network_name:    str,
    current_settings: dict,
    dry_run:         bool,
) -> Tuple[List[dict], List[dict]]:
    """
    Processes one network. Returns (before_records, after_records).
    Each record: {type, human, enabled, emails, action}
    action: already_ok | email_added | enabled | enabled_and_email | new_alert_added
    """
    alerts    = current_settings.get("alerts", [])
    alert_map = {a["type"]: a for a in alerts}  # preserves non-baseline alerts too

    before_records: List[dict] = []
    after_records:  List[dict] = []
    any_change = False

    for bid in BASELINE_IDS:
        existing = alert_map.get(bid)

        if existing:
            before_enabled = existing.get("enabled", False)
            before_emails  = [e.lower() for e in
                              existing.get("alertDestinations", {}).get("emails", [])]
        else:
            before_enabled = False
            before_emails  = []

        before_records.append({
            "type":    bid,
            "human":   BASELINE_HUMAN.get(bid, bid),
            "enabled": before_enabled,
            "emails":  before_emails,
            "exists":  existing is not None,
        })

        needs_enable = not before_enabled
        needs_email  = any(
            t.lower() not in before_emails for t in TARGET_EMAILS
        )

        if not needs_enable and not needs_email:
            after_records.append({
                "type":    bid,
                "human":   BASELINE_HUMAN.get(bid, bid),
                "enabled": before_enabled,
                "emails":  list(before_emails),
                "action":  "already_ok",
                "changed": False,
            })
            continue

        # Build updated entry (preserve everything, only add what's missing)
        if existing:
            updated = {k: v for k, v in existing.items()}
            dests   = dict(existing.get("alertDestinations", {}))
            emails  = [e.lower() for e in dests.get("emails", [])]
        else:
            updated = {"type": bid}
            dests   = {"allAdmins": False, "snmp": False, "httpServerIds": []}
            emails  = []

        updated["enabled"] = True
        for target in TARGET_EMAILS:
            if target.lower() not in emails:
                emails.append(target.lower())
        dests["emails"]              = emails
        updated["alertDestinations"] = dests
        alert_map[bid]               = updated
        any_change                   = True

        if not existing:
            action = "new_alert_added"
        elif needs_enable and needs_email:
            action = "enabled_and_email"
        elif needs_enable:
            action = "enabled"
        else:
            action = "email_added"

        after_records.append({
            "type":    bid,
            "human":   BASELINE_HUMAN.get(bid, bid),
            "enabled": True,
            "emails":  emails,
            "action":  action,
            "changed": True,
        })

    # Write back if changes needed and not a dry run
    if any_change and not dry_run:
        try:
            payload = {
                "alerts": list(alert_map.values()),
            }
            # Preserve defaultDestinations if present
            if "defaultDestinations" in current_settings:
                payload["defaultDestinations"] = current_settings["defaultDestinations"]

            dashboard.networks.updateNetworkAlertsSettings(network_id, **payload)
            print(f"      [UPDATED] {network_name}")
        except Exception as e:
            print(f"      [ERROR]   {network_name}: {e}")
    elif any_change and dry_run:
        print(f"      [DRY RUN] {network_name} -- would update")
    else:
        print(f"      [OK]      {network_name} -- no changes needed")

    return before_records, after_records

# ==========================================================
# PDF BUILDER -- REMEDIATION REPORT
# ==========================================================

BASELINE_IDS_SET = set(BASELINE_IDS)


def build_remediation_pdf(
    output_path:  str,
    org_name:     str,
    run_time:     datetime,
    dry_run:      bool,
    # List of {network_name, before: [records], after: [records]}
    network_results: List[dict],
) -> None:

    S     = build_styles()
    story: List = []

    # ---- Aggregate stats ----
    total_networks  = len(network_results)
    total_changes   = sum(
        1 for nr in network_results
        for r in nr["after"]
        if r.get("changed")
    )
    already_ok      = sum(
        1 for nr in network_results
        for r in nr["after"]
        if r.get("action") == "already_ok"
    )
    networks_with_changes = sum(
        1 for nr in network_results
        if any(r.get("changed") for r in nr["after"])
    )

    # Post-remediation baseline compliance per alert type
    post_compliance: Dict[str, str] = {}
    for bid in BASELINE_IDS:
        has_ok = any(
            r["enabled"] and all(t.lower() in [e.lower() for e in r["emails"]] for t in TARGET_EMAILS)
            for nr in network_results
            for r in nr["after"]
            if r["type"] == bid
        )
        has_no_email = any(
            r["enabled"] and any(t.lower() not in [e.lower() for e in r["emails"]] for t in TARGET_EMAILS)
            for nr in network_results
            for r in nr["after"]
            if r["type"] == bid
        )
        post_compliance[bid] = "OK" if has_ok else ("NO_EMAIL" if has_no_email else "OFF")

    ok_count = sum(1 for v in post_compliance.values() if v == "OK")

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
    story.append(Paragraph("Alert Baseline", S["cover_title_line"]))
    story.append(Paragraph("Remediation Report", S["cover_title_line"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph(org_name, S["cover_org"]))
    story.append(HRFlowable(width="100%", thickness=1, color=MID_GRAY, spaceAfter=14))
    story.append(Spacer(1, 0.1 * inch))

    # Stat block
    mode_color = AMBER if dry_run else GREEN
    stat_t = Table([[
        Paragraph(f"{total_networks}\nNetworks",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=NAVY, alignment=TA_CENTER, leading=24)),
        Paragraph(f"{networks_with_changes}\nNetworks Updated",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=NAVY if networks_with_changes == 0 else AMBER,
                           alignment=TA_CENTER, leading=24)),
        Paragraph(f"{total_changes}\nChanges Made",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=NAVY if total_changes == 0 else AMBER,
                           alignment=TA_CENTER, leading=24)),
        Paragraph(f"{ok_count}/{len(BASELINE_IDS)}\nBaseline Met",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=18,
                           textColor=GREEN if ok_count == len(BASELINE_IDS) else RED,
                           alignment=TA_CENTER, leading=24)),
        Paragraph(f"{'DRY RUN' if dry_run else 'APPLIED'}",
            ParagraphStyle("sc", fontName="Helvetica-Bold", fontSize=16,
                           textColor=mode_color, alignment=TA_CENTER, leading=24)),
    ]], colWidths=[1.5 * inch] * 5)
    stat_t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 14),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 14),
        ("GRID",          (0, 0), (-1, -1), 0.5, MID_GRAY),
        ("BOX",           (0, 0), (-1, -1), 1, MID_GRAY),
        # Highlight the mode cell
        ("BACKGROUND",    (4, 0), (4, 0),
            colors.HexColor("#FEF3C7") if dry_run else colors.HexColor("#D1FAE5")),
    ]))
    story.append(stat_t)
    story.append(Spacer(1, 0.2 * inch))

    meta_t = Table([
        ["Generated",      run_time.strftime("%B %d, %Y  %H:%M UTC")],
        ["Organization",   org_name],
        ["Target Email(s)", ", ".join(TARGET_EMAILS)],
        ["Mode",           "DRY RUN -- No changes were applied to Meraki" if dry_run
                           else "LIVE -- Changes were applied to Meraki API"],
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
        # Color the Mode row based on dry_run
        ("BACKGROUND",    (1, 3), (1, 3),
            colors.HexColor("#FEF3C7") if dry_run else colors.HexColor("#D1FAE5")),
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

    # =========================================================
    # SECTION 01 -- Before / After Summary
    # =========================================================
    story += section_banner("Before / After -- Baseline Alert Changes", S, "01")
    story.append(Paragraph(
        "Each baseline alert type across every network for this organization. "
        "BEFORE shows the state when the script ran. "
        "AFTER shows the state that was set (or would be set in DRY RUN mode). "
        "Already OK rows were untouched. "
        f"Target email(s): {', '.join(TARGET_EMAILS)}",
        S["body"]
    ))
    story.append(Spacer(1, 8))

    # Legend
    legend_items = [
        ("#1A7A4A", "Already OK -- no change needed"),
        ("#2B7BBD", "Email Added -- alert was enabled, email destination added"),
        ("#D97706", "Enabled + Email Added -- alert was off, now on with email"),
        ("#C8102E", "New Alert Created -- alert was absent from config entirely"),
    ]
    leg_data = [[
        Paragraph(f'<font color="{c}"><b>--</b></font>  {label}', S["small"])
        for c, label in legend_items
    ]]
    leg_t = Table([leg_data[0]], colWidths=[1.875 * inch] * 4)
    leg_t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("GRID",          (0, 0), (-1, -1), 0.3, MID_GRAY),
    ]))
    story.append(leg_t)
    story.append(Spacer(1, 8))

    for nr in network_results:
        net_name = nr["network_name"]
        before_map = {r["type"]: r for r in nr["before"]}
        after_map  = {r["type"]: r for r in nr["after"]}

        # Only show networks that had at least one change (or show all -- configurable)
        # Show all so the report is complete.
        net_hdr = Table(
            [[Paragraph(f"  {net_name}", S["subsection"])]],
            colWidths=[7.5 * inch]
        )
        net_hdr.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW",     (0, 0), (-1, 0),  1.5, RED),
        ]))

        tdata = [[
            Paragraph("Alert Type",        S["table_hdr_left"]),
            Paragraph("Priority",          S["table_hdr"]),
            Paragraph("Before\nEnabled",   S["table_hdr"]),
            Paragraph("Before\nEmail",     S["table_hdr"]),
            Paragraph("After\nEnabled",    S["table_hdr"]),
            Paragraph("After\nEmail",      S["table_hdr"]),
            Paragraph("Action",            S["table_hdr_left"]),
        ]]

        for bid in BASELINE_IDS:
            b  = before_map.get(bid, {})
            a  = after_map.get(bid, {})
            action      = a.get("action", "already_ok")
            ac          = ACTION_COLOR.get(action, "#4A5568")
            action_txt  = ACTION_LABEL.get(action, action)
            had_email   = all(t.lower() in b.get("emails", []) for t in TARGET_EMAILS)
            has_email   = all(t.lower() in a.get("emails", []) for t in TARGET_EMAILS)

            tdata.append([
                Paragraph(BASELINE_HUMAN.get(bid, bid), S["cell"]),
                Paragraph(
                    f'<font color="{PRIORITY_COLOR.get(get_priority(bid), DARK_GRAY).hexval()}">'
                    f'<b>{get_priority(bid)}</b></font>',
                    S["cell_center"]
                ),
                yn_para(b.get("enabled", False), S),
                yn_para(had_email, S),
                yn_para(a.get("enabled", True), S),
                yn_para(has_email, S),
                Paragraph(f'<font color="{ac}"><b>{action_txt}</b></font>', S["cell"]),
            ])

        ba_t = Table(tdata,
            colWidths=[1.85*inch, 0.75*inch, 0.65*inch, 0.65*inch, 0.65*inch, 0.65*inch, 1.55*inch],
            repeatRows=1)
        ba_t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR",     (0, 0), (-1, 0), WHITE),
            ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, 0), 8),
            ("TOPPADDING",    (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING",   (0, 0), (-1, -1), 5),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 5),
            ("GRID",          (0, 0), (-1, -1), 0.4, MID_GRAY),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [WHITE, LIGHT_GRAY]),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN",         (1, 0), (5, -1), "CENTER"),
        ]))

        story.append(KeepTogether([net_hdr, Spacer(1, 4), ba_t, Spacer(1, 12)]))

    story.append(PageBreak())

    # =========================================================
    # SECTION 02 -- Baseline Compliance (POST-remediation)
    # =========================================================
    story += section_banner(
        "Baseline Compliance -- Post-Remediation State", S, "02"
    )
    story.append(Paragraph(
        "Final baseline compliance status for this organization after remediation. "
        "OK = alert is enabled and the target email is configured on at least one network. "
        "In DRY RUN mode this reflects what the state WOULD be after applying changes.",
        S["body"]
    ))
    story.append(Spacer(1, 8))

    bl_data = [[
        Paragraph("Alert Type ID",  S["table_hdr_left"]),
        Paragraph("Human Name",     S["table_hdr_left"]),
        Paragraph("Priority",       S["table_hdr"]),
        Paragraph("Status",         S["table_hdr"]),
    ]]

    for bid in BASELINE_IDS:
        status = post_compliance.get(bid, "OFF")
        pc     = PRIORITY_COLOR.get(get_priority(bid), DARK_GRAY).hexval()

        if status == "OK":
            sp = Paragraph('<font color="#1A7A4A"><b>OK</b></font>', S["cell_center"])
        elif status == "NO_EMAIL":
            sp = Paragraph('<font color="#D97706"><b>NO EMAIL</b></font>', S["cell_center"])
        else:
            sp = Paragraph('<font color="#C8102E"><b>OFF</b></font>', S["cell_center"])

        bl_data.append([
            Paragraph(bid,                       S["cell_bold"]),
            Paragraph(BASELINE_HUMAN.get(bid, bid), S["cell"]),
            Paragraph(f'<font color="{pc}"><b>{get_priority(bid)}</b></font>',
                      S["cell_center"]),
            sp,
        ])

    bl_t = Table(bl_data,
        colWidths=[1.9*inch, 2.0*inch, 1.1*inch, 2.5*inch],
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
        ("LINEAFTER",     (0, 0), (0, -1),  2, RED),
    ]))
    story.append(bl_t)
    story.append(PageBreak())

    # =========================================================
    # SECTION 03 -- Network Alert Config (baseline types only, POST state)
    # =========================================================
    story += section_banner(
        "Network Alert Configuration -- Baseline Types Post-Remediation", S, "03"
    )
    story.append(Paragraph(
        "Baseline alert types only, showing the post-remediation configuration "
        "for each network. All email destinations are shown (not just the target). "
        "Non-baseline alerts are not repeated here -- see the alert_status.pdf for the full picture.",
        S["body"]
    ))
    story.append(Spacer(1, 8))

    for nr in network_results:
        net_name   = nr["network_name"]
        after_recs = nr["after"]

        net_hdr = Table(
            [[Paragraph(f"  {net_name}", S["subsection"])]],
            colWidths=[7.5 * inch]
        )
        net_hdr.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), LIGHT_GRAY),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW",     (0, 0), (-1, 0),  1.5, RED),
        ]))

        nd = [[
            Paragraph("Alert Type ID",      S["table_hdr_left"]),
            Paragraph("Human Name",         S["table_hdr_left"]),
            Paragraph("Priority",           S["table_hdr"]),
            Paragraph("Enabled",            S["table_hdr"]),
            Paragraph("Email Destinations", S["table_hdr_left"]),
        ]]

        for r in after_recs:
            pc       = PRIORITY_COLOR.get(get_priority(r["type"]), DARK_GRAY).hexval()
            s_col    = "#1A7A4A" if r["enabled"] else "#C8102E"
            em_str   = ", ".join(r["emails"]) if r["emails"] else "none"
            nd.append([
                Paragraph(r["type"],    S["cell_bold"]),
                Paragraph(r["human"],   S["cell"]),
                Paragraph(f'<font color="{pc}"><b>{get_priority(r["type"])}</b></font>',
                          S["cell_center"]),
                Paragraph(f'<font color="{s_col}"><b>{"ON" if r["enabled"] else "OFF"}</b></font>',
                          S["cell_center"]),
                Paragraph(em_str,       S["cell"]),
            ])

        story.append(KeepTogether([
            net_hdr,
            Spacer(1, 4),
            std_table(nd, [1.5*inch, 1.5*inch, 0.9*inch, 0.6*inch, 3.0*inch]),
            Spacer(1, 14),
        ]))

    story.append(PageBreak())

    # =========================================================
    # SECTION 04 -- Email Addresses Post-Remediation
    # =========================================================
    story += section_banner(
        "Email Addresses -- Post-Remediation", S, "04"
    )
    story.append(Paragraph(
        "All unique email addresses configured on baseline alert destinations for this "
        "organization after remediation, and which alert types each receives.",
        S["body"]
    ))
    story.append(Spacer(1, 8))

    # Build post-remediation email index for this org
    post_email: Dict[str, set] = defaultdict(set)
    for nr in network_results:
        for r in nr["after"]:
            for em in r.get("emails", []):
                post_email[em].add(r["type"])

    if post_email:
        em_data = [[
            Paragraph("Email Address",  S["table_hdr_left"]),
            Paragraph("Alert Types Receiving Notifications", S["table_hdr_left"]),
        ]]
        for address in sorted(post_email.keys()):
            alert_list = ", ".join(sorted(
                post_email[address],
                key=lambda t: (PRIORITY_ORDER.get(get_priority(t), 2), t)
            ))
            # Highlight the target email
            addr_style = S["have_email"] if address.lower() in [t.lower() for t in TARGET_EMAILS] \
                         else S["cell_bold"]
            em_data.append([
                Paragraph(address,    addr_style),
                Paragraph(alert_list, S["cell"]),
            ])
        story.append(std_table(em_data, [2.8 * inch, 4.7 * inch]))
    else:
        story.append(Paragraph(
            "No email addresses configured after remediation. "
            "This is unexpected -- check collection errors.",
            ParagraphStyle("warn", fontName="Helvetica-Bold",
                           fontSize=9, textColor=RED)
        ))

    # =========================================================
    # BUILD PDF
    # =========================================================
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=0.5 * inch,
        rightMargin=0.5 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"Alert Remediation Report -- {org_name}",
        author="<ORG_NAME>",
    )
    doc.build(
        story,
        onFirstPage=lambda c, d: None,
        onLaterPages=lambda c, d: remediation_header_footer(c, d, org_name, dry_run),
    )


# ==========================================================
# MAIN
# ==========================================================

if not API_KEY:
    raise SystemExit("Set MERAKI_API_KEY environment variable before running.")

dashboard = meraki.DashboardAPI(
    API_KEY,
    suppress_logging=True,
    output_log=False,
    print_console=False,
)

run_time = datetime.now(timezone.utc)
mode_tag = "DRY RUN" if DRY_RUN else "LIVE"

print("=" * 65)
print(f"  <ORG_NAME> -- Meraki Alert Baseline Remediation")
print(f"  Mode         : {mode_tag}")
print(f"  Target email : {', '.join(TARGET_EMAILS)}")
print(f"  Baseline IDs : {len(BASELINE_IDS)}")
print("=" * 65)
print()

print("Fetching organizations...")
orgs = dashboard.organizations.getOrganizations()
print(f"  Found {len(orgs)} organizations\n")

skipped  = []
errors   = []
org_summaries = []

for org in orgs:
    org_id   = org["id"]
    org_name = org.get("name", "Unknown").strip()

    org_dir      = os.path.join(LOG_ROOT, org_name)
    write_output = os.path.isdir(org_dir)

    print(f"  ORG: {org_name}")

    # Fetch networks
    try:
        networks = dashboard.organizations.getOrganizationNetworks(org_id)
    except meraki.exceptions.APIError as e:
        msg = str(e)
        if "400" in msg or "license" in msg.lower() or "not found" in msg.lower():
            print(f"    [SKIP] Unlicensed or inaccessible\n")
            skipped.append(org_name)
            continue
        print(f"    [ERROR] {msg}\n")
        errors.append(f"{org_name} | {msg}")
        continue

    if not networks:
        print(f"    [SKIP] No networks\n")
        skipped.append(org_name)
        continue

    network_results: List[dict] = []

    for net in networks:
        net_id   = net["id"]
        net_name = net.get("name", "Unknown").strip()

        try:
            current = dashboard.networks.getNetworkAlertsSettings(net_id)
        except meraki.exceptions.APIError as e:
            print(f"    [ERROR] {net_name}: {e}")
            errors.append(f"{org_name} | {net_name} | {e}")
            continue

        before_recs, after_recs = remediate_network(
            dashboard  = dashboard,
            network_id = net_id,
            network_name = net_name,
            current_settings = current,
            dry_run    = DRY_RUN,
        )

        network_results.append({
            "network_name": net_name,
            "before":       before_recs,
            "after":        after_recs,
        })

    # Write per-org PDF if folder exists
    if write_output and network_results:
        safe_name = safe_org_filename(org_name)
        pdf_path  = os.path.join(org_dir, f"{safe_name}_remediated.pdf")
        try:
            build_remediation_pdf(
                output_path      = pdf_path,
                org_name         = org_name,
                run_time         = run_time,
                dry_run          = DRY_RUN,
                network_results  = network_results,
            )
            print(f"    -> Wrote {pdf_path}")
        except Exception as e:
            print(f"    [PDF ERROR] {org_name}: {e}")
            errors.append(f"{org_name} | PDF build failed | {e}")
    elif not write_output:
        print(f"    -> No org folder -- PDF skipped")

    # Track summary for console output
    changes = sum(1 for nr in network_results for r in nr["after"] if r.get("changed"))
    org_summaries.append({
        "org":     org_name,
        "nets":    len(network_results),
        "changes": changes,
    })
    print()

# ==========================================================
# FINAL SUMMARY
# ==========================================================

print("=" * 65)
print(f"  COMPLETE  --  {mode_tag}")
print(f"  Run time  : {run_time.strftime('%Y-%m-%d %H:%M UTC')}")
print(f"  Target    : {', '.join(TARGET_EMAILS)}")
print()

total_org_changes = sum(s["changes"] for s in org_summaries)
print(f"  {'ORG':<45} {'NETWORKS':>8}  {'CHANGES':>8}")
print(f"  {'-'*45} {'-'*8}  {'-'*8}")
for s in org_summaries:
    flag = " *" if s["changes"] > 0 else ""
    print(f"  {s['org']:<45} {s['nets']:>8}  {s['changes']:>8}{flag}")
print()
print(f"  Total changes : {total_org_changes}")
print(f"  Skipped orgs  : {len(skipped)}")
print(f"  Errors        : {len(errors)}")
if DRY_RUN:
    print()
    print("  ** DRY RUN -- No changes were written to Meraki. **")
    print("  ** Set DRY_RUN = False and re-run to apply.       **")
print("=" * 65)