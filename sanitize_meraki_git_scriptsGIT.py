#!/usr/bin/env python3
"""
sanitize_meraki_git_scripts.py
Purpose: Sanitize *GIT.py copies of Meraki scripts for public GitHub publishing.
         Only modifies files ending with "GIT.py". Originals remain untouched.

Version: 2.0
Date: 2026-03-05
"""

import os
import re
import logging
from typing import Dict

ROOT_PATH: str = r"C:\LOGS\Meraki"

REPLACEMENTS: Dict[str, str] = {
    "<ORG_NAME>": "<ORG_NAME>",
    "<ORG_NAME>": "<ORG_NAME>",
    "<ORG_NAME>": "<ORG_NAME>",
    "<ORG_DOMAIN>": "<ORG_DOMAIN>",
    "helpdesk@<ORG_DOMAIN>": "<HELPDESK_EMAIL>",
    "<TICKETING_SYSTEM>": "<TICKETING_SYSTEM>",
    "<ORG_NAME>Logo.png": "<ORG_LOGO_FILE>",
}

WEBHOOK_REGEX = r"<WEBHOOK_URL>"']+"

SANITIZED_HEADER = """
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
"""

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)


def validate_path(path: str) -> None:
    if not os.path.exists(path):
        raise FileNotFoundError(path)


def find_git_scripts(path: str):
    for name in os.listdir(path):
        if name.endswith("GIT.py"):
            yield os.path.join(path, name)


def sanitize_file(path: str) -> None:

    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    replacements = 0

    for old, new in REPLACEMENTS.items():
        if old in content:
            content = content.replace(old, new)
            replacements += 1

    webhook_hits = re.findall(WEBHOOK_REGEX, content)
    for url in webhook_hits:
        content = content.replace(url, "<WEBHOOK_URL>")
        replacements += 1

    if "PUBLIC GITHUB VERSION" not in content:
        content = SANITIZED_HEADER + "\n" + content

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

    logging.info("Sanitized %s | replacements=%d", path, replacements)


def main() -> None:

    validate_path(ROOT_PATH)

    git_files = list(find_git_scripts(ROOT_PATH))

    if not git_files:
        logging.info("No GIT scripts found.")
        return

    logging.info("Found %d GIT scripts", len(git_files))

    for path in git_files:
        sanitize_file(path)


if __name__ == "__main__":
    main()