"""Values shared by the agent and the server."""
from __future__ import annotations

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

EVENT_KINDS = (
    "observation",            # baseline learning data point
    "rce_child_process",      # web app / database started a shell or downloader
    "outbound_connection",    # unfamiliar outbound connection / reverse shell
    "metadata_access",        # cloud metadata service touched
    "sensitive_file_read",    # credentials / secrets read by an unfamiliar process
    "sensitive_file_change",  # SSH keys, passwd, sudoers, .env ... changed
    "brute_force_success",    # successful login after many failures
    "admin_login",            # privileged login (server decides if it is unusual)
    "agent_offline",
    "agent_online",
)

BASELINE_KINDS = ("exec", "outbound", "metadata", "fileread", "login")

METADATA_IPS = frozenset({"169.254.169.254", "fd00:ec2::254", "100.100.100.200", "168.63.129.16"})
