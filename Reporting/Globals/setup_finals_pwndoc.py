#!/usr/bin/env python3
"""Set up a minimal Finals findings-only PwnDoc configuration.

This script configures the Finals finding layout without altering full-report sections. It uploads the findings-only DOCX, creates the
finding-level custom fields used by that template, creates a dedicated audit type,
and verifies the result.

The script uses only the Python standard library.
"""

import argparse
import base64
import getpass
import http.cookiejar
import ipaddress
import json
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree as ET


# ============================================================================
# QUICK CONFIG
# ============================================================================

BASE_URL = "https://localhost:8443"
TEMPLATE_NAME = "Finals"
TEMPLATE_FILE = Path(__file__).resolve().with_name(
    "Finals_PwnDoc_Template.docx"
)

AUDIT_TYPE_NAME = "Finals"
PRIMARY_LOCALE = "en"
PRIMARY_LANGUAGE = "English"
VERIFY_TLS = False
UPDATE_TEMPLATE_IF_EXISTS = True

# Header colors correspond to the CVSS v3.1 base severity. PwnDoc uses
# "noneColor" for a valid score of 0.0, displayed as Informative in our DOCX.
SEVERITY_COLORS = {
    "criticalColor": "#E53935",    # Red
    "highColor": "#FB8C00",        # Orange
    "mediumColor": "#FDD835",      # Yellow
    "lowColor": "#4CAF50",         # Green
    "noneColor": "#FFFFFF",        # Informative / None
}

RISK_OPTIONS = ["Very Low", "Low", "Medium", "High", "Critical"]
REASSESSMENT_STATUSES = [
    "New Finding", "Remediated", "Partially Remediated",
    "Not Remediated", "Unable to Verify", "Not Applicable",
]
REMEDIATION_PRIORITIES = [
    "Immediate (24 Hours)", "Short-Term (72 Hours)",
    "Within 30 Days", "Long-Term", "Informational",
]

FIELD_TAGS = {
    "Finding ID": "findingid",
    "Business Risk": "businessrisk",
    "Risk Impact": "riskimpact",
    "Risk Probability": "riskprobability",
    "Original Finding ID": "originalfindingid",
    "Reassessment Status": "reassessmentstatus",
    "Remediation Priority": "remediationpriority",
    "Business Impact": "businessimpact",
    "Technical Impact": "technicalimpact",
}


def field(label, kind="input", size=6, options=None, description=""):
    return {
        "label": label,
        "fieldType": kind,
        "display": "finding",
        "displaySub": "",
        "size": size,
        "description": description,
        "options": options or [],
        "default": "",
    }


FIELDS = [
    field("Finding ID", description="Optional report ID override; otherwise the PwnDoc IDX-### ID is used."),
    field("Business Risk", "select", 4, RISK_OPTIONS, "Business risk rating, independent of CVSS severity."),
    field("Risk Impact", "select", 4, RISK_OPTIONS, "Impact for the business risk evaluation."),
    field("Risk Probability", "select", 4, RISK_OPTIONS, "Likelihood for the business risk evaluation."),
    field("Original Finding ID", description="The original report finding ID, for retested vulnerabilities."),
    field("Reassessment Status", "select", 6, REASSESSMENT_STATUSES,
          "Validation outcome of the prior finding or New Finding for new weaknesses."),
    field("Remediation Priority", "select", 6, REMEDIATION_PRIORITIES,
          "Recommended remediation timeline."),
    field("Business Impact", "text", 12, description="Business-facing impact narrative (rich text)."),
    field("Technical Impact", "text", 12, description="Technical impact narrative (rich text)."),
]

# The findings-only template intentionally uses no custom report sections.
SECTIONS = []


# Exact tags that must exist in the DOCX before the script will upload it.
REQUIRED_TEMPLATE_TAGS = [
    "{#findings}",
    "{findingid | d: identifier}", "{title}",
    "{@cvss.cellColor}", "{cvss.baseSeverity == 'None' ? 'Informative' : cvss.baseSeverity}", "{cvss.baseMetricScore}", "{cvss.vectorString}",
    "{businessrisk}", "{riskimpact}", "{riskprobability}",
    "{vulnType}", "{@affected | d: 'Not specified' | convertHTML}",
    "{originalfindingid}", "{reassessmentstatus}", "{remediationpriority}",
    "{-w:p description}", "{/description}",
    "{-w:p businessimpact}", "{/businessimpact}",
    "{-w:p technicalimpact}", "{/technicalimpact}",
    "{-w:p observation}", "{/observation}",
    "{-w:p remediation}", "{/remediation}",
    "{-w:p poc}", "{-w:p images}", "{%image}", "{caption}",
    "{/images}", "{/poc}", "{/findings}",
]

# ============================================================================
# API CLIENT
# ============================================================================


class PwnDocError(RuntimeError):
    pass


class Client:
    def __init__(self, base_url, verify_tls=False):
        self.base = base_url.rstrip("/")

        cookie_jar = http.cookiejar.CookieJar()

        if verify_tls:
            ssl_context = ssl.create_default_context()
        else:
            ssl_context = ssl._create_unverified_context()

        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cookie_jar),
            urllib.request.HTTPSHandler(context=ssl_context),
        )

    def request(self, method, path, body=None):
        data = None
        headers = {
            "Accept": "application/json",
            "User-Agent": "cptc-findings-pwndoc-bootstrap/1.0",
        }

        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            self.base + path,
            data=data,
            headers=headers,
            method=method,
        )

        try:
            with self.opener.open(request, timeout=30) as response:
                raw = response.read()

                if not raw:
                    return None

                try:
                    payload = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    return raw.decode("utf-8", errors="replace")

                if isinstance(payload, dict) and payload.get("status") == "error":
                    message = (
                        payload.get("message")
                        or payload.get("datas")
                        or payload.get("data")
                        or payload
                    )

                    raise PwnDocError(str(message))

                if isinstance(payload, dict):
                    if "data" in payload:
                        return payload["data"]

                    # Compatibility with older PwnDoc response wrappers.
                    if "datas" in payload:
                        return payload["datas"]

                return payload

        except urllib.error.HTTPError as error:
            raw = error.read().decode("utf-8", errors="replace")

            try:
                payload = json.loads(raw)

                if isinstance(payload, dict):
                    message = (
                        payload.get("message")
                        or payload.get("datas")
                        or payload.get("data")
                        or raw
                    )
                else:
                    message = raw

            except json.JSONDecodeError:
                message = raw

            raise PwnDocError(
                f"{method} {path} -> HTTP {error.code}: {message}"
            ) from error

        except urllib.error.URLError as error:
            raise PwnDocError(
                f"Could not reach {self.base}: {error.reason}"
            ) from error

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body):
        return self.request("POST", path, body)

    def put(self, path, body):
        return self.request("PUT", path, body)

    def login(self, username, password, totp=None):
        body = {
            "username": username,
            "password": password,
        }

        if totp:
            body["totpToken"] = totp

        self.post("/api/users/token", body)

        return self.get("/api/users/me")


# ============================================================================
# LOCAL TEMPLATE PREFLIGHT
# ============================================================================


WORD_NAMESPACE = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
}


def say(prefix, text):
    print(f"{prefix} {text}")


def read_docx_paragraphs(path):
    if not path.exists():
        raise PwnDocError(f"Template not found: {path}")

    if path.suffix.lower() != ".docx":
        raise PwnDocError(f"Template must be a .docx file: {path}")

    try:
        with zipfile.ZipFile(path, "r") as archive:
            xml_bytes = archive.read("word/document.xml")
    except (zipfile.BadZipFile, KeyError) as error:
        raise PwnDocError(
            f"Could not read Word document structure from {path}: {error}"
        ) from error

    root = ET.fromstring(xml_bytes)
    paragraphs = []

    for paragraph in root.findall(".//w:p", WORD_NAMESPACE):
        text_parts = []

        for text_node in paragraph.findall(".//w:t", WORD_NAMESPACE):
            if text_node.text:
                text_parts.append(text_node.text)

        paragraphs.append("".join(text_parts).strip())

    return paragraphs


def extract_tags(paragraphs):
    tag_pattern = re.compile(r"\{[^{}]+\}")
    tags = []

    for paragraph in paragraphs:
        tags.extend(tag_pattern.findall(paragraph))

    return tags


def preflight_template(path, verbose=True):
    paragraphs = read_docx_paragraphs(path)
    all_text = "\n".join(paragraphs)
    tags = extract_tags(paragraphs)

    errors = []
    warnings = []

    for required_tag in REQUIRED_TEMPLATE_TAGS:
        if required_tag not in all_text:
            errors.append(f"Missing required tag: {required_tag}")

    # CRITICAL: verify the finding scope spans ALL top-level report tables.
    # Checking only for the literal tags (the old script) missed a broken
    # template that generated an entire table full of "undefined" values.
    with zipfile.ZipFile(path) as docx:
        root = ET.fromstring(docx.read("word/document.xml"))
    body = root.find("w:body", WORD_NAMESPACE)
    if body is None:
        errors.append("DOCX is missing its Word document body")
    else:
        children = list(body)
        ns = WORD_NAMESPACE["w"]
        def is_paragraph(node):
            return node.tag == "{" + ns + "}p"
        def is_table(node):
            return node.tag == "{" + ns + "}tbl"
        def node_text(node):
            return "".join((t.text or "") for t in node.findall(".//w:t", WORD_NAMESPACE)).strip()
        openings = [i for i, node in enumerate(children)
                    if is_paragraph(node) and node_text(node) == "{#findings}"]
        closings = [i for i, node in enumerate(children)
                    if is_paragraph(node) and node_text(node) == "{/findings}"]
        tables = [i for i, node in enumerate(children) if is_table(node)]
        if len(openings) != 1 or len(closings) != 1:
            errors.append("Finding loop must have exactly one opening and closing body-level paragraph")
        elif not (openings[0] < closings[0]):
            errors.append("The finding loop's opening tag must come before its closing tag")
        elif not tables or any(not (openings[0] < i < closings[0]) for i in tables):
            errors.append("The {#findings} and {/findings} paragraphs MUST surround all report tables; otherwise exported fields become 'undefined'")

    # PwnDoc/docxtemplater raw HTML insertions must be alone in their paragraph.
    for paragraph in paragraphs:
        if "{@" in paragraph and not re.fullmatch(r"\{@[^{}]+\}", paragraph):
            errors.append(
                "Raw HTML tag is not alone in its paragraph: " + paragraph
            )

        if "{%image}" in paragraph and paragraph != "{%image}":
            errors.append(
                "Image tag is not alone in its paragraph: " + paragraph
            )

    # Confirm every custom field expected by this setup is represented in the DOCX.
    for label, tag_name in FIELD_TAGS.items():
        expected_tag = ("{-w:p " + tag_name + "}" if tag_name in ("businessimpact", "technicalimpact") else ("{findingid | d: identifier}" if tag_name == "findingid" else "{" + tag_name + "}"))

        if expected_tag not in all_text:
            errors.append(
                f"Custom field '{label}' is configured, but {expected_tag} "
                "is not present in the template."
            )

    # These are not fatal, but they usually indicate the wrong template was selected.
    if "{-w:p poc}" not in all_text or "{-w:p images}" not in all_text:
        warnings.append(
            "The PoC screenshot/image loop was not detected. Validation screenshots "
            "may not render."
        )

    if verbose:
        print("Template preflight")
        print("------------------")
        print(f"Template: {path}")
        print(f"Paragraphs checked: {len(paragraphs)}")
        print(f"Tags found: {len(tags)}")

        if warnings:
            for warning in warnings:
                say("[!]", warning)

        if errors:
            for error in errors:
                say("[X]", error)
        else:
            say("[+]", "Template tag preflight PASSED.")

            print("\nCustom field tag mapping")
            print("------------------------")

            for label, tag_name in FIELD_TAGS.items():
                print(f"{label:22} -> {{{tag_name}}}")

            print("Observation             -> Business Impact (built-in)")
            print("Remediation             -> Recommended Remediation (built-in)")
            print("PoC text                -> Evidence / Validation Steps")
            print("PoC images              -> Evidence Screenshots / Captions")

    return not errors


# ============================================================================
# HELPERS
# ============================================================================


def backup_json(name, obj):
    backup_directory = Path.cwd() / ".pwndoc-finals-findings-backup"
    backup_directory.mkdir(exist_ok=True)

    backup_path = backup_directory / (
        f"{datetime.now():%Y%m%d-%H%M%S}-{name}.json"
    )

    backup_path.write_text(
        json.dumps(
            obj,
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    return backup_path


def local_text(value, locales):
    return [
        {
            "locale": locale,
            "value": value,
        }
        for locale in locales
    ]


def local_options(values, locales):
    return [
        {
            "locale": locale,
            "value": value,
        }
        for locale in locales
        for value in values
    ]


def prompt_password(prompt="PwnDoc admin password: "):
    return getpass.getpass(prompt)


# ============================================================================
# FIRST RUN / AUTHENTICATION
# ============================================================================


def initialize_admin_if_needed(client, args):
    needs_initialization = client.get("/api/users/init")

    if not needs_initialization:
        return None

    if args.verify_only:
        raise PwnDocError(
            "PwnDoc has no users yet. Run the setup normally once before --verify-only."
        )

    print("\nFirst PwnDoc Administrator")
    print("---------------------------")
    say("[*]", "This is a brand-new PwnDoc instance. Creating the first admin.")

    username = args.username or input("Admin username: ").strip()
    firstname = args.firstname or input("Admin first name: ").strip()
    lastname = args.lastname or input("Admin last name: ").strip()

    if not username or not firstname or not lastname:
        raise PwnDocError(
            "Username, first name, and last name are required to initialize PwnDoc."
        )

    password = prompt_password("New admin password: ")
    confirmation = prompt_password("Confirm admin password: ")

    if password != confirmation:
        raise PwnDocError("Admin passwords did not match.")

    client.post(
        "/api/users/init",
        {
            "username": username,
            "password": password,
            "firstname": firstname,
            "lastname": lastname,
        },
    )

    say("[+]", f"Created first PwnDoc administrator: {username}")

    return username, password


def authenticate(client, args, initialized_credentials=None):
    if initialized_credentials:
        username, password = initialized_credentials
        totp = None
    else:
        username = args.username or input("PwnDoc admin username: ").strip()
        password = prompt_password()
        totp = args.totp

        if totp is None:
            totp = input("TOTP code (Enter if none): ").strip() or None

    if not username:
        raise PwnDocError("A PwnDoc username is required.")

    user = client.login(
        username,
        password,
        totp,
    )

    say("[+]", f"Authenticated as {user.get('username', username)}")

    if "admin" not in user.get("roles", []):
        say(
            "[!]",
            "This account is not an admin. Template/custom-data changes may fail.",
        )

    return user


# ============================================================================
# LANGUAGE
# ============================================================================


def ensure_primary_language(client):
    languages = client.get("/api/data/languages") or []

    locales = [
        language.get("locale")
        for language in languages
        if language.get("locale")
    ]

    if PRIMARY_LOCALE not in locales:
        client.post(
            "/api/data/languages",
            {
                "locale": PRIMARY_LOCALE,
                "language": PRIMARY_LANGUAGE,
            },
        )

        say(
            "[+]",
            f"Created PwnDoc language: {PRIMARY_LANGUAGE} ({PRIMARY_LOCALE})",
        )

        languages = client.get("/api/data/languages") or []
        locales = [
            language.get("locale")
            for language in languages
            if language.get("locale")
        ]

    if not locales:
        raise PwnDocError("No usable PwnDoc languages exist.")

    locale = PRIMARY_LOCALE if PRIMARY_LOCALE in locales else locales[0]

    return locales, locale


# ============================================================================
# TEMPLATE
# ============================================================================


def ensure_template(client, path):
    if not preflight_template(path, verbose=False):
        raise PwnDocError(
            "Template preflight failed. Run with --preflight-only to see the problems."
        )

    templates = client.get("/api/templates") or []

    existing = next(
        (
            template
            for template in templates
            if template.get("name") == TEMPLATE_NAME
        ),
        None,
    )

    payload = {
        "name": TEMPLATE_NAME,
        "ext": "docx",
        "file": base64.b64encode(path.read_bytes()).decode("ascii"),
    }

    if existing:
        if UPDATE_TEMPLATE_IF_EXISTS:
            client.put(
                f"/api/templates/{existing['_id']}",
                payload,
            )

            say("[+]", f"Updated template: {TEMPLATE_NAME}")
        else:
            say("[*]", f"Template already exists: {TEMPLATE_NAME}")

        return existing["_id"]

    created = client.post(
        "/api/templates",
        payload,
    )

    say("[+]", f"Uploaded template: {TEMPLATE_NAME}")

    return created["_id"]


# ============================================================================
# CUSTOM FIELDS
# ============================================================================


def ensure_fields(client, locales):
    fields = client.get("/api/data/custom-fields") or []
    need_update = False

    for specification in FIELDS:
        match = next(
            (
                field
                for field in fields
                if field.get("label") == specification["label"]
                and field.get("display") == specification["display"]
                and (field.get("displaySub") or "")
                == specification["displaySub"]
            ),
            None,
        )

        options = local_options(
            specification.get("options", []),
            locales,
        )

        text = local_text(
            specification.get("default", ""),
            locales,
        )

        if match:
            if match.get("fieldType") != specification["fieldType"]:
                raise PwnDocError(
                    f"Conflicting custom field '{specification['label']}': "
                    f"existing type {match.get('fieldType')}, "
                    f"needed {specification['fieldType']}. "
                    "Resolve that field manually, then rerun."
                )

            changed = False

            desired_metadata = {
                "size": specification["size"],
                "offset": 0,
                "required": False,
                "inline": False,
                "description": specification["description"],
            }

            for key, value in desired_metadata.items():
                if match.get(key) != value:
                    match[key] = value
                    changed = True

            if not match.get("text"):
                match["text"] = text
                changed = True

            if specification["fieldType"] == "select":
                current_options = {
                    (option.get("locale"), option.get("value"))
                    for option in match.get("options", [])
                }

                wanted_options = {
                    (option.get("locale"), option.get("value"))
                    for option in options
                }

                if current_options != wanted_options:
                    match["options"] = options
                    changed = True

            need_update |= changed
            say("[*]", f"Field exists: {specification['label']}")

        else:
            payload = {
                "label": specification["label"],
                "fieldType": specification["fieldType"],
                "display": specification["display"],
                "displaySub": specification["displaySub"],
                "size": specification["size"],
                "offset": 0,
                "required": False,
                "inline": False,
                "description": specification["description"],
                "text": text,
                "options": options,
            }

            created = client.post(
                "/api/data/custom-fields",
                payload,
            )

            fields.append(created)
            say("[+]", f"Created field: {specification['label']}")

    if need_update:
        backup_path = backup_json(
            "custom-fields",
            fields,
        )

        say("[*]", f"Custom-field backup: {backup_path}")

        client.put(
            "/api/data/custom-fields",
            fields,
        )

        say("[+]", "Synchronized existing CPTC findings fields")


# ============================================================================
# AUDIT TYPE
# ============================================================================


def clean_type(audit_type):
    return {
        "name": audit_type["name"],
        "templates": [
            {
                "template": template.get("template"),
                "locale": template.get("locale"),
            }
            for template in audit_type.get("templates", [])
            if template.get("template") and template.get("locale")
        ],
        "sections": list(audit_type.get("sections", [])),
        "hidden": list(audit_type.get("hidden", [])),
        "stage": audit_type.get("stage", "default"),
    }


def ensure_audit_type(client, template_id, locales):
    audit_types = client.get("/api/data/audit-types") or []

    desired = {
        "name": AUDIT_TYPE_NAME,
        "templates": [
            {
                "template": template_id,
                "locale": locale,
            }
            for locale in locales
        ],
        "sections": [],
        "hidden": [],
        "stage": "default",
    }

    existing = next(
        (
            audit_type
            for audit_type in audit_types
            if audit_type.get("name") == AUDIT_TYPE_NAME
        ),
        None,
    )

    if not existing:
        client.post(
            "/api/data/audit-types",
            desired,
        )

        say("[+]", f"Created audit type: {AUDIT_TYPE_NAME}")
        return

    if clean_type(existing) == clean_type(desired):
        say("[*]", f"Audit type already correct: {AUDIT_TYPE_NAME}")
        return

    backup_path = backup_json(
        "audit-types",
        audit_types,
    )

    say("[*]", f"Audit-type backup: {backup_path}")

    synchronized = [
        clean_type(desired)
        if audit_type.get("name") == AUDIT_TYPE_NAME
        else clean_type(audit_type)
        for audit_type in audit_types
    ]

    client.put(
        "/api/data/audit-types",
        synchronized,
    )

    say("[+]", f"Synchronized audit type: {AUDIT_TYPE_NAME}")


# ============================================================================
# CVSS COLOR SETTINGS
# ============================================================================


def ensure_cvss_colors(client):
    settings = client.get("/api/settings")
    if not isinstance(settings, dict):
        raise PwnDocError("PwnDoc did not return a valid settings object")

    report = settings.setdefault("report", {})
    public = report.setdefault("public", {})
    scoring = public.get("scoringMethods", {})
    if not scoring.get("CVSS3"):
        raise PwnDocError(
            "CVSS 3.1 scoring is disabled in this PwnDoc instance. "
            "Enable CVSS3 under Settings > Report before applying the finding template."
        )

    colors = public.setdefault("cvssColors", {})
    changes = {k: v for k, v in SEVERITY_COLORS.items() if colors.get(k, "").upper() != v.upper()}
    if not changes:
        say("[*]", "CVSS severity colors already match Finals palette")
        return

    backup_path = backup_json("settings-before-color-update", settings)
    say("[*]", f"Settings backup: {backup_path}")
    colors.update(changes)
    client.put("/api/settings", settings)
    updated = client.get("/api/settings")
    stored = updated.get("report", {}).get("public", {}).get("cvssColors", {})
    for key, value in SEVERITY_COLORS.items():
        if stored.get(key, "").upper() != value.upper():
            raise PwnDocError(f"CVSS color update not confirmed: {key}")
    say("[+]", "CVSS header palette saved (Critical red, High orange, Medium yellow, Low green, Informative white)")


# ============================================================================
# VERIFICATION
# ============================================================================


def verify(client, template_path=None):
    templates = client.get("/api/templates") or []
    fields = client.get("/api/data/custom-fields") or []
    audit_types = client.get("/api/data/audit-types") or []
    settings = client.get("/api/settings") or {}

    wanted_fields = {
        (
            field["label"],
            field["display"],
            field["displaySub"],
        )
        for field in FIELDS
    }

    have_fields = {
        (
            field.get("label"),
            field.get("display"),
            field.get("displaySub") or "",
        )
        for field in fields
    }

    template_ok = any(
        template.get("name") == TEMPLATE_NAME
        for template in templates
    )

    audit_type_ok = any(
        audit_type.get("name") == AUDIT_TYPE_NAME
        for audit_type in audit_types
    )

    fields_ok = wanted_fields <= have_fields
    configured_colors = settings.get("report", {}).get("public", {}).get("cvssColors", {})
    colors_ok = all(configured_colors.get(k, "").upper() == v.upper() for k,v in SEVERITY_COLORS.items())

    local_template_ok = True

    if template_path is not None:
        local_template_ok = preflight_template(
            template_path,
            verbose=False,
        )

    print("\nVerification")
    print("------------")
    print(f"Local template: {'OK' if local_template_ok else 'FAILED'}")
    print(f"PwnDoc template: {'OK' if template_ok else 'MISSING'}")
    print(
        "Custom fields:  "
        f"{len(wanted_fields & have_fields)}/{len(wanted_fields)}"
    )
    print(f"Audit type:     {'OK' if audit_type_ok else 'MISSING'}")
    print(f"Severity colors:{' OK' if colors_ok else ' MISMATCH'}")

    return (
        local_template_ok
        and template_ok
        and fields_ok
        and audit_type_ok
        and colors_ok
    )


# ============================================================================
# OPTIONAL TEST AUDIT
# ============================================================================


def create_test_audit(client, locale):
    name = "Finals Template Test"
    audits = client.get("/api/audits") or []

    if any(audit.get("name") == name for audit in audits):
        say("[*]", f"Test audit already exists: {name}")
        return

    result = client.post(
        "/api/audits",
        {
            "name": name,
            "language": locale,
            "auditType": AUDIT_TYPE_NAME,
        },
    )

    audit = result.get("audit", result)
    audit_id = audit.get("_id")

    say("[+]", f"Created test audit: {name}")

    if audit_id:
        say("[*]", f"Open: {client.base}/audits/{audit_id}")

    print("\nTest finding checklist")
    print("----------------------")
    print("Add one realistic finding and fill:")
    print("  [ ] Finding ID (or default PwnDoc ID), title, CVSS v3.1 vector")
    print("  [ ] Business Risk, Risk Probability (Likelihood), Risk Impact")
    print("  [ ] Original Finding ID and Reassessment Status")
    print("  [ ] Remediation Priority, scope, finding type")
    print("  [ ] Description, Business Impact, Technical Impact")
    print("  [ ] PoC/Evidence text + screenshot with caption")
    print("  [ ] For Informative use a valid 0.0 CVSS v3.1 vector")
    print(f"Then generate the report with {TEMPLATE_NAME}.")


# ============================================================================
# TEAM NETWORK ACCESS
# ============================================================================


def detect_team_ipv4_addresses():
    """Return likely LAN IPv4 addresses, excluding common virtual/container links."""
    try:
        result = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return []

    candidates = []
    ignored_prefixes = (
        "docker",
        "br-",
        "veth",
        "virbr",
        "zt",
    )

    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue

        interface = parts[1]
        address = parts[3].split("/", 1)[0]

        if interface == "lo" or interface.startswith(ignored_prefixes):
            continue

        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue

        if parsed.version != 4 or parsed.is_loopback:
            continue

        candidates.append((interface, address))

    return candidates


def validate_team_ip(value):
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError as error:
        raise PwnDocError(
            f"'{value}' is not a valid IP address. Use the IPv4 address of the "
            "PwnDoc host on the Finals network."
        ) from error

    if parsed.version != 4:
        raise PwnDocError("Use an IPv4 address for --team-ip.")

    if parsed.is_loopback:
        raise PwnDocError(
            "127.0.0.1 is localhost and cannot be used by teammates. "
            "Enter the host's LAN/competition-network IPv4 address instead."
        )

    return str(parsed)


def choose_team_ip(provided=None, no_prompt=False):
    """Get the address teammates should enter in their browsers."""
    if provided:
        return validate_team_ip(provided)

    if no_prompt or not sys.stdin.isatty():
        return None

    candidates = detect_team_ipv4_addresses()

    print("\nFinals Network Access")
    print("---------------------")

    if candidates:
        print("Detected possible host addresses:")
        for interface, address in candidates:
            print(f"  {interface:<12} {address}")
        print()

    print(
        "Enter the IPv4 address teammates should use to reach this PwnDoc host.\n"
        "This does not have to be known ahead of time; enter the competition/LAN IP\n"
        "assigned to this machine after you connect to the team network."
    )

    while True:
        value = input("Team-access IP (press Enter to skip): ").strip()

        if not value:
            return None

        try:
            return validate_team_ip(value)
        except PwnDocError as error:
            print(f"[!] {error}")


def get_8443_listeners():
    try:
        result = subprocess.run(
            ["ss", "-ltnH"],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return []

    listeners = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue

        local = parts[3]
        if local.endswith(":8443") or local.endswith("]:8443"):
            listeners.append(local)

    return listeners


def show_team_access(team_ip):
    if not team_ip:
        print("\n[*] Team-access IP was not set.")
        print("    Later, rerun with: --team-ip <HOST_IP>")
        return

    listeners = get_8443_listeners()

    print("\nFinals PwnDoc Access")
    print("---------------------")
    print(f"Host IP:  {team_ip}")
    print(f"Team URL: https://{team_ip}:8443")

    if not listeners:
        print("Port 8443: no listener detected with ss")
        print("[!] Confirm PwnDoc is running before teammates connect.")
        return

    print("Port 8443 listeners:")
    for listener in listeners:
        print(f"  {listener}")

    public_bind = any(
        listener.startswith("0.0.0.0:8443")
        or listener.startswith("*:8443")
        or listener.startswith("[::]:8443")
        for listener in listeners
    )

    exact_bind = any(
        listener.startswith(f"{team_ip}:8443")
        for listener in listeners
    )

    loopback_only = all(
        listener.startswith("127.0.0.1:8443")
        or listener.startswith("[::1]:8443")
        for listener in listeners
    )

    if public_bind or exact_bind:
        print("[+] Port 8443 appears reachable on the selected host interface.")
    elif loopback_only:
        print("[!] PwnDoc is listening only on localhost.")
        print("    Docker/Compose must publish 8443 on 0.0.0.0 (or this host IP)")
        print("    before teammates can connect.")
    else:
        print("[!] Port 8443 is listening, but the bind address could not be confirmed")
        print("    for the selected team IP. Test from a teammate's machine.")

    print("\nTeammate test:")
    print(f"  curl -kI https://{team_ip}:8443")
    print(f"  # or open https://{team_ip}:8443 in a browser")


# ============================================================================
# MAIN
# ============================================================================


def main():
    argument_parser = argparse.ArgumentParser(
        description=(
            "Set up the Finals findings-only template and custom fields in PwnDoc."
        )
    )

    argument_parser.add_argument(
        "--url",
        default=BASE_URL,
    )

    argument_parser.add_argument(
        "--template",
        type=Path,
        default=TEMPLATE_FILE,
    )

    argument_parser.add_argument(
        "--username",
    )

    argument_parser.add_argument(
        "--firstname",
    )

    argument_parser.add_argument(
        "--lastname",
    )

    argument_parser.add_argument(
        "--totp",
    )

    argument_parser.add_argument(
        "--create-test-audit",
        action="store_true",
    )

    argument_parser.add_argument(
        "--verify-only",
        action="store_true",
    )

    argument_parser.add_argument(
        "--preflight-only",
        action="store_true",
        help="Check the DOCX tags locally without connecting to PwnDoc.",
    )

    argument_parser.add_argument(
        "--team-ip",
        help=(
            "IPv4 address teammates should use to reach this host. "
            "If omitted, the script asks interactively after setup."
        ),
    )

    argument_parser.add_argument(
        "--no-network-prompt",
        action="store_true",
        help="Do not ask for the Finals/LAN access IP after setup.",
    )

    argument_parser.add_argument(
        "--verify-tls",
        action="store_true",
        default=VERIFY_TLS,
    )

    args = argument_parser.parse_args()

    print("Finals Findings-Only PwnDoc Setup")
    print("===============================")
    print(f"PwnDoc:     {args.url}")
    print(f"Template:   {args.template}")
    print(f"Template ID: {TEMPLATE_NAME}")
    print(f"Audit type: {AUDIT_TYPE_NAME}\n")

    try:
        if args.preflight_only:
            return 0 if preflight_template(args.template) else 1

        if not preflight_template(args.template):
            print("\n[X] Template preflight failed. Nothing was uploaded.")
            return 1

        client = Client(
            args.url,
            args.verify_tls,
        )

        initialized_credentials = initialize_admin_if_needed(
            client,
            args,
        )

        authenticate(
            client,
            args,
            initialized_credentials,
        )

        if args.verify_only:
            ready = verify(
                client,
                args.template,
            )

            if ready:
                print("\n[+] Finals findings-only verification PASSED.")
                team_ip = choose_team_ip(
                    args.team_ip,
                    args.no_network_prompt,
                )
                show_team_access(team_ip)
                return 0

            print("\n[!] Finals findings-only verification FAILED.")
            return 1

        locales, locale = ensure_primary_language(client)

        print("\n1) Findings-only template")
        template_id = ensure_template(
            client,
            args.template,
        )

        print("\n2) Finding custom fields")
        ensure_fields(
            client,
            locales,
        )

        print("\n3) Findings-only audit type")
        ensure_audit_type(
            client,
            template_id,
            locales,
        )

        print("\n4) Severity-based header colors")
        ensure_cvss_colors(client)

        if args.create_test_audit:
            print("\n5) Test audit")
            create_test_audit(
                client,
                locale,
            )

        ready = verify(
            client,
            args.template,
        )

        if ready:
            print("\n[+] Finals findings-only PwnDoc setup is READY.")
            print(f"    Audit type: {AUDIT_TYPE_NAME}")
            print(f"    Template:   {TEMPLATE_NAME}")
            print("\nRecommended next step:")
            print("  Create a test audit, add one full finding with 2-3 screenshots,")
            print("  generate the DOCX, and confirm colors and screenshot captions render.")

            team_ip = choose_team_ip(
                args.team_ip,
                args.no_network_prompt,
            )
            show_team_access(team_ip)
            return 0

        print("\n[!] Setup verification failed.")
        return 1

    except PwnDocError as error:
        print(f"\n[X] {error}")
        return 1

    except KeyboardInterrupt:
        print("\n[!] Cancelled.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
