#!/usr/bin/env python3
"""
Deep Instinct policy audit.

1. Counts the policies on the tenant (total and by OS).
2. Exports every setting of each Windows policy (WindowsPolicyData) to Excel.
3. Compares each policy against the recommended best practices and adds
   compliance sheets to the same workbook.

Usage:
    python di_policy_audit.py

The script prompts for the appliance URL and the API key every time it runs, so
the same script can be pointed at any appliance (they all share the same API).
Nothing is read from environment variables, to avoid querying the wrong appliance
by accident. For unattended use you can pass --url and/or --api-key instead.

Requires: requests, openpyxl
"""
import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime

import requests
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

API_PATH = "/api/v1"


def normalise_base_url(raw):
    """Accept 'host', 'https://host', 'https://host/', or the full '.../api/v1/' form
    and return 'https://host/api/v1'."""
    url = raw.strip().strip("'\"").rstrip("/")
    if not url:
        return ""
    if "://" not in url:
        url = "https://" + url
    # Drop any path after the host (e.g. /api/v1, /api/v1/swagger.json, /#/...)
    scheme, rest = url.split("://", 1)
    host = rest.split("/", 1)[0].split("#", 1)[0].split("?", 1)[0]
    return f"{scheme}://{host}{API_PATH}"


def prompt_for_appliance_and_key(url_arg=None, key_arg=None):
    """Ask which appliance to query and for its API key."""
    base_url = normalise_base_url(url_arg or "")
    while not base_url:
        base_url = normalise_base_url(
            input("Appliance URL (e.g. https://myappliance.customers.deepinstinctweb.com): "))
    api_key = key_arg
    while not api_key:
        api_key = input("API key for this appliance: ").strip()
    return base_url, api_key

# Fields that must never be written to the spreadsheet.
SENSITIVE_FIELDS = {
    "uninstall_password",
    "disable_password",
    "uninstall_password_hash",
    "disable_password_hash",
}

# Settings deliberately left out of the export and comparison sheets.
EXCLUDED_FIELDS = {
    "automatic_brain_upgrade",
    "enable_scheduled_scan",
    "scheduled_scan_mode",
    "scheduled_scan_day_of_week",
    "scheduled_scan_day_of_month",
    "scheduled_scan_week",
    "scheduled_scan_time",
    "hide_d_client_ui",
    "action_on_prevented_files",
    "process_tampering",
    "direct_system_calls",
    "deep_memory_scanning",
    "gradual_deployment",
    "integrate_agent_with_windows_security_center",
    "network_isolated_permitted_connections",
    "suspicious_activity_detection",
}

# ---------------------------------------------------------------------------
# Best practices, mapped from the console labels to WindowsPolicyData fields.
# Each entry: console label -> (API field name, expected value)
# ---------------------------------------------------------------------------
BEST_PRACTICES = {}


def _add(labels_to_fields, expected):
    for label, field in labels_to_fields.items():
        BEST_PRACTICES[label] = (field, expected)


_add({
    "Known PUA": "protection_level_pua",
    "Ransomware Behavior": "ransomware_behavior",
    "Arbitrary Shellcode": "arbitrary_shellcode_execution",
    "Remote Code Injection": "remote_code_injection",
    "Reflective DLL Injection": "reflective_dll_loading",
    ".Net Reflection": "reflective_dotnet_injection",
    "AMSI Bypass": "amsi_bypass",
    "Credential Dumping": "credentials_dump",
    "Known Payload Execution": "known_payload_execution",
    "HTML Applications": "html_applications_action",
    "ActiveScript Execution - If allowed by Windows, action when non-allow-listed script runs": "activescript_action",
    "Suspicious Script Execution": "suspicious_script_execution",
    "Malicious PowerShell Command Execution": "malicious_powershell_command_execution",
    "Malicious JavaScript Execution": "malicious_js_command_execution",
}, "PREVENT")

_add({
    "Dual use tools": "dual_use",
    "Suspicious PowerShell Command Execution": "suspicious_powershell_command_execution",
    "PowerShell execution": "powershell_script_action",
    "Embedded DDE in Office files": "embedded_dde_object_in_office_document",
}, "ALLOW")

_add({
    "Enable D-Cloud Services": "enable_dcloud_services",
    "Scan Files Accessed from Network": "scan_network_drives",
    "In-Memory Protection": "in_memory_protection",
}, True)

_add({
    "Upgrades Enabled": "automatic_upgrade",
}, False)

# "Moderate" is "MEDIUM" in the API enum (DISABLED/LOW/MEDIUM/HIGH/VERY_HIGH).
_add({
    "PE Detection Threshold": "detection_level",
    "PE Prevention Threshold": "prevention_level",
}, "MEDIUM")

_add({"Macro Execution": "office_macro_script_action"}, "USE_D_BRAIN")

# API: prevent_all_activescript_usage  ALLOW = "use the default Windows action"
_add({
    "ActiveScript Execution - When ActiveScripts are executed": "prevent_all_activescript_usage",
}, "ALLOW")


# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------
class DeepInstinctClient:
    def __init__(self, base_url, api_key, verify=True):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        # The API expects the raw key in the Authorization header (no "Bearer").
        self.session.headers.update({"Authorization": api_key, "Accept": "application/json"})
        self.session.verify = verify

    def check_connection(self):
        """Unauthenticated-safe reachability check using /health_check."""
        resp = self.session.get(f"{self.base_url}/health_check", timeout=30)
        resp.raise_for_status()

    def _get(self, path):
        url = f"{self.base_url}{path}"
        resp = self.session.get(url, timeout=60)
        if resp.status_code == 401 or resp.status_code == 403:
            sys.exit(f"Authentication/permission error ({resp.status_code}) calling {path}. "
                     "Check the API key (needs at least READ_ONLY).")
        resp.raise_for_status()
        return resp.json()

    def get_policies(self):
        return self._get("/policies/")

    def get_policy_data(self, policy_id):
        payload = self._get(f"/policies/{policy_id}/data")
        # Response is a PolicyDataEnvelope: {"data": {"model": "WindowsPolicyData", ...}}
        return payload.get("data", payload)


# ---------------------------------------------------------------------------
# Spreadsheet helpers
# ---------------------------------------------------------------------------
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(bold=True, color="FFFFFF")
PASS_FILL = PatternFill("solid", fgColor="C6EFCE")
FAIL_FILL = PatternFill("solid", fgColor="FFC7CE")
WARN_FILL = PatternFill("solid", fgColor="FFEB9C")


def style_sheet(ws, widths=None, freeze="A2"):
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center")
    ws.freeze_panes = freeze
    ws.auto_filter.ref = ws.dimensions
    for idx, col in enumerate(ws.columns, start=1):
        if widths and idx in widths:
            ws.column_dimensions[get_column_letter(idx)].width = widths[idx]
            continue
        longest = max((len(str(c.value)) if c.value is not None else 0) for c in col)
        ws.column_dimensions[get_column_letter(idx)].width = min(max(12, longest + 2), 60)


def cell_value(value):
    """Make a value safe for Excel (lists/dicts become JSON, None becomes blank)."""
    if isinstance(value, (list, dict)):
        return json.dumps(value)
    return value


# ---------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------
def policy_sort_key(pol):
    """Sort by MSP name (blank MSP names last), then by policy name."""
    msp = (pol.get("msp_name") or "").strip()
    return (msp == "", msp.lower(), str(pol.get("name") or "").lower())


def analyse_policies(policies):
    total = len(policies)
    by_os = Counter(p.get("os", "UNKNOWN") for p in policies)
    print(f"\nFound {total} policies:")
    for os_name, count in sorted(by_os.items()):
        print(f"  {os_name:<30} {count}")
    return by_os


def export_windows_policies(client, policies, wb):
    policies = sorted(policies, key=policy_sort_key)  # Policy Summary + all later sheets follow this order
    windows = [p for p in policies if p.get("os") == "WINDOWS"]
    print(f"\nExporting WindowsPolicyData for {len(windows)} Windows policies...")

    exported = []  # list of (policy_meta, data_dict)
    for i, pol in enumerate(windows, start=1):
        pid = pol["id"]
        print(f"  [{i}/{len(windows)}] {pol.get('name')} (id {pid})")
        try:
            data = client.get_policy_data(pid)
        except requests.HTTPError as exc:
            print(f"    ! Failed to fetch policy {pid}: {exc}")
            continue
        if data.get("model") != "WindowsPolicyData":
            print(f"    ! Unexpected model {data.get('model')!r}, skipping")
            continue
        data = {k: v for k, v in data.items() if k not in EXCLUDED_FIELDS}
        exported.append((pol, data))

    # Sheet: policy list summary
    ws_sum = wb.active
    ws_sum.title = "Policy Summary"
    ws_sum.append(["Policy ID", "Name", "OS", "Default policy", "Comment", "MSP ID", "MSP name"])
    for pol in policies:
        ws_sum.append([pol.get("id"), pol.get("name"), pol.get("os"),
                       pol.get("is_default_policy"), pol.get("comment"),
                       pol.get("msp_id"), pol.get("msp_name")])
    style_sheet(ws_sum)

    # Sheet: one row per Windows policy, one column per setting
    fields = []
    for _, data in exported:
        for key in data:
            if key not in SENSITIVE_FIELDS and key != "model" and key not in fields:
                fields.append(key)

    ws = wb.create_sheet("Windows Policy Settings")
    ws.append(["Policy ID", "Policy name", "MSP name", "Default policy"] + fields)
    for pol, data in exported:
        ws.append([pol["id"], pol.get("name"), pol.get("msp_name") or "", pol.get("is_default_policy")] +
                  [cell_value(data.get(f)) for f in fields])
    style_sheet(ws, freeze="E2")

    redacted = sorted(SENSITIVE_FIELDS)
    print(f"  Password/hash fields not exported: {', '.join(redacted)}")
    return exported


def normalise(value):
    if isinstance(value, str):
        return value.strip().upper()
    return value


def compare_to_best_practice(exported, wb):
    print("\nComparing policies against best practices...")
    exported = sorted(exported, key=lambda e: policy_sort_key(e[0]))
    ws = wb.create_sheet("Best Practice Comparison")
    ws.append(["Policy ID", "Policy name", "MSP name", "Setting", "API field",
               "Recommended", "Actual", "Status"])

    per_policy = {}
    for pol, data in exported:
        counts = Counter()
        for label, (field, expected) in BEST_PRACTICES.items():
            if field not in data:
                actual, status = "(not present)", "MISSING"
            else:
                actual = data[field]
                status = "PASS" if normalise(actual) == normalise(expected) else "FAIL"
            counts[status] += 1
            ws.append([pol["id"], pol.get("name"), pol.get("msp_name") or "", label, field,
                       expected, actual, status])
        per_policy[pol["id"]] = (pol, counts)

    style_sheet(ws, widths={4: 60, 5: 40}, freeze="A2")
    for row in ws.iter_rows(min_row=2):
        status_cell = row[7]
        status_cell.fill = {"PASS": PASS_FILL, "FAIL": FAIL_FILL}.get(status_cell.value, WARN_FILL)

    # Per-policy compliance summary
    ws2 = wb.create_sheet("Compliance Summary")
    ws2.append(["Policy ID", "Policy name", "MSP name", "Checks", "Pass", "Fail", "Compliance %"])
    for pid, (pol, c) in per_policy.items():
        total = sum(c.values())
        pct = round(100 * c["PASS"] / total, 1) if total else 0
        ws2.append([pid, pol.get("name"), pol.get("msp_name") or "", total, c["PASS"], c["FAIL"], pct])
        print(f"  {pol.get('name'):<40} {c['PASS']}/{total} pass ({pct}%)")
    style_sheet(ws2)

    # Fail-only view for quick remediation
    ws3 = wb.create_sheet("Deviations Only")
    ws3.append(["Policy ID", "Policy name", "MSP name", "Setting", "API field",
                "Recommended", "Actual", "Status"])
    for row in ws.iter_rows(min_row=2, values_only=True):
        if row[7] != "PASS":
            ws3.append(list(row))
    style_sheet(ws3, widths={4: 60, 5: 40})
    for row in ws3.iter_rows(min_row=2):
        row[7].fill = FAIL_FILL if row[7].value == "FAIL" else WARN_FILL

    build_all_policies_tab(exported, per_policy, wb)


def build_all_policies_tab(exported, per_policy, wb):
    """Single tab: one row per policy, one column per setting (settings run across the top).
    A 'Recommended' row under the headers shows the best-practice value. Each setting cell
    is green if it matches best practice and red if it does not (amber if the API did not
    return it). The policy name cell is green if the policy passes every check, otherwise
    red. The tab is green only if every policy is fully compliant, otherwise red."""
    by_field = {field: (label, expected) for label, (field, expected) in BEST_PRACTICES.items()}

    # Best-practice settings first, then every other setting seen in any policy
    fields = [field for _, (field, _) in BEST_PRACTICES.items()]
    for _, data in exported:
        for key in data:
            if key not in SENSITIVE_FIELDS and key != "model" and key not in fields:
                fields.append(key)

    def header_for(field):
        # Console-style name where we have one, otherwise the API field name
        return by_field[field][0] if field in by_field else field

    ws = wb.create_sheet("All Policies")
    ws.append(["Policy name", "MSP name", "Policy ID"] + [header_for(f) for f in fields])
    ws.append(["Recommended (best practice)", "", ""] +
              [by_field[f][1] if f in by_field else "" for f in fields])
    for pol, data in exported:
        ws.append([pol.get("name"), pol.get("msp_name") or "", pol["id"]] +
                  [cell_value(data[f]) if f in data else "(not present)" for f in fields])

    style_sheet(ws, widths={1: 38, 2: 28, 3: 10}, freeze="D3")
    ws.auto_filter.ref = None  # the Recommended row would be treated as data
    ws.row_dimensions[1].height = 75
    for col in range(4, 4 + len(fields)):
        ws.column_dimensions[get_column_letter(col)].width = 22
        ws.cell(row=1, column=col).alignment = Alignment(wrap_text=True, vertical="center",
                                                         horizontal="center")
        ws.cell(row=2, column=col).alignment = Alignment(horizontal="center")
        for r in range(3, 3 + len(exported)):
            ws.cell(row=r, column=col).alignment = Alignment(horizontal="center")
    for col in range(1, 4 + len(fields)):
        ws.cell(row=2, column=col).font = Font(bold=True, italic=True)
        ws.cell(row=2, column=col).fill = PatternFill("solid", fgColor="D9D9D9")

    all_compliant = True
    for idx, (pol, data) in enumerate(exported):
        row = 3 + idx
        counts = per_policy[pol["id"]][1]
        compliant = counts["FAIL"] == 0 and counts["MISSING"] == 0
        all_compliant = all_compliant and compliant
        ws.cell(row=row, column=1).fill = PASS_FILL if compliant else FAIL_FILL
        ws.cell(row=row, column=1).font = Font(bold=True)
        for c, field in enumerate(fields, start=4):
            if field not in by_field:
                continue
            expected = by_field[field][1]
            if field not in data:
                fill = WARN_FILL
            else:
                fill = PASS_FILL if normalise(data[field]) == normalise(expected) else FAIL_FILL
            ws.cell(row=row, column=c).fill = fill

    ws.sheet_properties.tabColor = "00B050" if all_compliant else "FF0000"


def main():
    parser = argparse.ArgumentParser(description="Deep Instinct policy export and best-practice audit")
    parser.add_argument("--url", default=None, help="Appliance URL (prompted for if omitted)")
    parser.add_argument("--api-key", default=None, help="API key (prompted for if omitted)")
    parser.add_argument("--output", default=None,
                        help="Excel file name (always saved inside the appliance-named folder)")
    parser.add_argument("--no-verify", action="store_true", help="Disable TLS verification (not recommended)")
    args = parser.parse_args()

    base_url, api_key = prompt_for_appliance_and_key(args.url, args.api_key)
    host = base_url.split("://", 1)[1].split("/", 1)[0]
    # Folder is named after the appliance URL (host only, ':' swapped out as it is invalid on Windows)
    folder = host.replace(":", "_")
    # First part of the appliance URL (e.g. 'ps-dpa2') is kept in the file name
    hostname_only = host.split(":")[0]
    if hostname_only.replace(".", "").isdigit():  # IPv4 address: keep it whole, not just '10'
        short_name = host.replace(":", "_")
    else:
        short_name = host.split(".")[0].replace(":", "_") or "appliance"
    filename = (os.path.basename(args.output) if args.output
                else f"di_policy_audit_{short_name}_{datetime.now():%Y%m%d_%H%M}.xlsx")

    print(f"\nQuerying appliance: {host}")
    client = DeepInstinctClient(base_url, api_key, verify=not args.no_verify)
    try:
        client.check_connection()
    except requests.RequestException as exc:
        sys.exit(f"Could not reach {base_url}: {exc}\nCheck the appliance URL and your network/VPN.")

    # Only create the folder once the appliance has been reached, so a mistyped URL
    # doesn't leave an empty folder behind.
    os.makedirs(folder, exist_ok=True)
    output = os.path.join(folder, filename)

    # Step 1: analyse number of policies
    policies = client.get_policies()
    analyse_policies(policies)

    # Step 2: export WindowsPolicyData for each Windows policy
    wb = Workbook()
    exported = export_windows_policies(client, policies, wb)
    wb.save(output)
    print(f"\nExport complete -> {output}")

    # Step 3: compare against best practices (adds sheets to the same workbook)
    if exported:
        compare_to_best_practice(exported, wb)
        wb.save(output)
        print(f"\nComparison complete -> {output}")
    else:
        print("\nNo Windows policies exported, nothing to compare.")


if __name__ == "__main__":
    main()
