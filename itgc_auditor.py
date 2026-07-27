import platform
import subprocess
import json
import os
# import sys
from datetime import datetime
from typing import Any, Dict

# ==================================================================
# 1. OS DETECTION & SYSTEM COMMAND COLLECTORS
# ==================================================================

def get_os_type():
    """Detect operating system."""
    return platform.system()

def run_cmd(cmd: Any):
    """Utility to execute shell commands safely."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return res.stdout.strip()
    except Exception as e:
        return f"Error executing command: {str(e)}"

def collect_windows_user_access():
    """Audit Windows users via PowerShell WMI/CIM queries"""
    findings: list[Any] = []

    # Query Local Users
    ps_user_cmd = [
        "powershell", "-Command",
        "Get-LocalUser | Select-Object Name, Enabled, PasswordExpires, LastLogon | ConvertTo-Json"
    ]
    raw_users = run_cmd(ps_user_cmd)

    ps_admin_cmd = [
        "powershell", "-Command",
        "Get-LocalGroupMember -Group 'Administrators' | Select-Object Name -ExpandProperty Name"
    ]
    raw_admins = run_cmd(ps_admin_cmd)
    admins = raw_admins.splitlines() if raw_admins else []

    try:
        users = json.loads(raw_users)
        if isinstance(users, dict): # Si il y a un seul utilisateur
            users: list[Any] = [users]

        for user in users:
            name = user.get("Name", "Unknown")
            enabled = user.get("Enabled", False)
            pwd_expires = user.get("PasswordExpires", None)
            # last_logon = user.get("LastLogon")
            is_admin = any(name.lower() in admin.lower() for admin in admins)

            # Rule 1: Non-expiring Password check
            if enabled and pwd_expires is None:
                findings.append({
                    "control": "User Access - Password Policy",
                    "user": name,
                    "issue": "Account active with Password that Never Expires.",
                    "risk": "HIGH" if is_admin else "MEDIUM"
                })

            # Rule 2: Non-standard Admin Privileges
            if is_admin and name.lower() not in ["administrator", "admin"]:
                findings.append({
                    "control": "User Access - Privilege Management",
                    "user": name,
                    "issue": "Account assigned local Administrator privileges.",
                    "risk": "HIGH"
                })

            # Rule 3: Account Status
            if not enabled:
                findings.append({
                    "control": "User Access - Account Lifecycle",
                    "user": name,
                    "issue": "Disabled account present on system.",
                    "risk": "LOW"
                })
    except json.JSONDecodeError:
        findings.append({
            "control": "System Audit Execution",
            "user": "N/A",
            "issue": "Failed to parse Powershell JSON user data.",
            "risk": "HIGH"
        })

    return findings

# ==================================================================
# 2. AUDIT ENGINE & COMPLIANCE EVALUATOR
# ==================================================================

def run_itgc_audit():
    os_name = get_os_type()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(f"[*] Starting ITGC Compliance Audit on {os_name} system...")

    if os_name == "Windows":
        findings = collect_windows_user_access()
    else:
        findings = [{
            "control": "OS Compatibility",
            "user": "N/A",
            "issue": f"Unsupported OS detected: {os_name}",
            "risk": "HIGH"
        }]

    result: Dict[str, Any] = {
        "metadata": {
            "timestamp": timestamp,
            "os": os_name,
            "hostname": platform.node()
        },
        "findings": findings
    }

    return result

# ==================================================================
# 3. HTML REPORT GENERATOR
# ==================================================================

def generate_html_report(audit_data: Dict[str, Any], output_filepath: str="ITGC_Audit_Report.html"):
    meta = audit_data["metadata"]
    findings = audit_data["findings"]

    # Calculate statistics
    high_count = sum(1 for f in findings if f["risk"] == "HIGH")
    med_count = sum(1 for f in findings if f["risk"] == "MEDIUM")
    low_count = sum(1 for f in findings if f["risk"] == "LOW")

    html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>ITGC Audit Compliance Report</title>
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f4f6f9; color: #333; margin: 20px; }}
                .header {{ background-color: #1e293b; color: white; padding: 20px; border-radius: 8px; margin-bottom: 20px; }}
                .summary-container {{ display: flex; gap: 15px; margin-bottom: 25px; }}
                .card {{ flex: 1; padding: 15px; border-radius: 8px; color: white; text-align: center; font-weight: bold; }}
                .bg-high {{ background-color: #ef4444; }}
                .bg-med {{ background-color: #f59e0b; }}
                .bg-low {{ background-color: #3b82f6; }}
                .card span {{ display: block; font-size: 24px; margin-top: 5px; }}
                table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
                th, td {{ padding: 12px 15px; text-align: left; border-bottom: 1px solid #e2e8f0; }}
                th {{ background-color: #0f172a; color: white; }}
                tr:hover {{ background-color: #f8fafc; }}
                .badge {{ padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; color: white; display: inline-block; }}
            </style>
        </head>

        <body>

            <div class="header">
                <h2>ITGC User Access & Security Audit Findings</h2>
                <p><strong>Host:</strong> {meta['hostname']} | <strong>OS:</strong> {meta['os']} | <strong>Generated:</strong> {meta['timestamp']}</p>
            </div>

            <div class="summary-container">
                <div class="card bg-high">High Risk Findings <span>{high_count}</span></div>
                <div class="card bg-med">Medium Risk Findings <span>{med_count}</span></div>
                <div class="card bg-low">Low Risk / Informational <span>{low_count}</span></div>
            </div>

            <table>
                <thead>
                    <tr>
                        <th>Control Category</th>
                        <th>Target User / Scope</th>
                        <th>Audit Issue Description</th>
                        <th>Risk Rating</th>
                    </tr>
                </thead>
                <tbody>
    """

    if not findings:
        html_content += """<tr><td colspan="4" style="text-align:center;">No compliance issues or user anomalies detected.</td></tr>"""
    else:
        for f in findings:
            badge_class = "bg-high" if f["risk"] == "HIGH" else "bg-med" if f["risk"] =="MEDIUM" else "bg-low"
            html_content += f"""
                <tr>
                    <td>{f['control']}</td>
                    <td><code>{f['user']}</code></td>
                    <td>{f['issue']}</td>
                    <td><span class="badge {badge_class}">{f['risk']}</span></td>
                </tr>
            """

    html_content += """
                </tbody>
            </table>
        </body>
    </html>
    """

    with open(output_filepath, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"[+] Audit complete! Report exported to: {os.path.abspath(output_filepath)}")

# ==================================================================
# MAIN EXECUTION
# ==================================================================

if __name__ == "__main__":
    audit_results = run_itgc_audit()
    generate_html_report(audit_results)
