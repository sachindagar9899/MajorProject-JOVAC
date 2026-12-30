import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional


def parse_linux_auth_log(log_line: str) -> Optional[Dict[str, Any]]:
    """Parse common Linux /var/log/auth.log or /var/log/secure log lines safely."""
    line = log_line.strip()
    if not line:
        return None

    event_type = "system_log"
    severity = "info"
    source_ip = "127.0.0.1"
    target = "localhost"
    user_account = "root"

    # Failed SSH / sudo authentication
    if "Failed password for" in line or "authentication failure" in line:
        event_type = "auth_failure"
        severity = "high"
        ip_match = re.search(r"from ([\d\.]+) port", line)
        if ip_match:
            source_ip = ip_match.group(1)
        user_match = re.search(r"for (invalid user )?([^\s]+) from", line)
        if user_match:
            user_account = user_match.group(2)
        return {
            "event_type": event_type,
            "severity": severity,
            "source_ip": source_ip,
            "target": target,
            "user_account": user_account,
            "message": f"Linux Auth Failure: user '{user_account}' from {source_ip}",
            "raw_log": line,
            "log_source": "linux_auth",
            "is_simulated": False,
        }

    # Sudo privilege escalation
    if "sudo:" in line and "COMMAND=" in line:
        event_type = "privilege_escalation"
        severity = "medium"
        user_match = re.search(r"sudo:\s+([^\s:]+)\s*:", line)
        if user_match:
            user_account = user_match.group(1)
        cmd_match = re.search(r"COMMAND=(.+)$", line)
        cmd = cmd_match.group(1) if cmd_match else "unknown"
        return {
            "event_type": event_type,
            "severity": severity,
            "source_ip": "127.0.0.1",
            "target": "sudo_subsystem",
            "user_account": user_account,
            "message": f"Sudo execution by '{user_account}': {cmd[:120]}",
            "raw_log": line,
            "log_source": "linux_auth",
            "is_simulated": False,
        }

    return None


def parse_windows_event_log(event_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Parse Windows Security Event (EventID 4625 Failed Login, 4624 Successful, 4672 Admin Logon, 4720 User Created)."""
    event_id = str(event_dict.get("EventID", event_dict.get("id", "")))
    message = str(event_dict.get("Message", event_dict.get("message", "")))
    source_ip = event_dict.get("IpAddress", event_dict.get("source_ip", "127.0.0.1"))
    target_user = event_dict.get("TargetUserName", event_dict.get("user", "Administrator"))

    if event_id == "4625" or "4625" in message or "Logon Failure" in message:
        return {
            "event_type": "auth_failure",
            "severity": "high",
            "source_ip": source_ip if source_ip != "-" else "127.0.0.1",
            "target": "Windows Active Directory / Workstation",
            "user_account": target_user,
            "message": f"Windows Event 4625: Logon Failure for user '{target_user}' from {source_ip}",
            "raw_log": str(event_dict),
            "log_source": "windows_event",
            "is_simulated": False,
        }

    if event_id == "4672" or "Special privileges assigned" in message:
        return {
            "event_type": "privilege_escalation",
            "severity": "medium",
            "source_ip": source_ip if source_ip != "-" else "127.0.0.1",
            "target": "Local Security Authority",
            "user_account": target_user,
            "message": f"Windows Event 4672: Special Privileges Assigned to '{target_user}'",
            "raw_log": str(event_dict),
            "log_source": "windows_event",
            "is_simulated": False,
        }

    if event_id == "4720" or "A user account was created" in message:
        return {
            "event_type": "policy_violation",
            "severity": "high",
            "source_ip": source_ip if source_ip != "-" else "127.0.0.1",
            "target": "SAM Database",
            "user_account": target_user,
            "message": f"Windows Event 4720: New User Account '{target_user}' created",
            "raw_log": str(event_dict),
            "log_source": "windows_event",
            "is_simulated": False,
        }

    return {
        "event_type": event_dict.get("event_type", "system_log"),
        "severity": event_dict.get("severity", "info"),
        "source_ip": source_ip,
        "target": "Windows Host",
        "user_account": target_user,
        "message": message[:200] or f"Windows Event {event_id}",
        "raw_log": str(event_dict),
        "log_source": "windows_event",
        "is_simulated": False,
    }
