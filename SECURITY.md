# Security policy

Watchpost is security software, so please report vulnerabilities privately.

- Use GitHub's **"Report a vulnerability"** (Security tab) on this repository, or email the maintainers listed in the repository profile.
- Include affected version, reproduction steps and impact. Do not open a public issue for unfixed vulnerabilities.
- You can expect an acknowledgement within 72 hours.

## Threat model in one paragraph

Watchpost assumes the **server is trusted** and a **monitored host may become hostile**. A root attacker on a monitored host can read that host's agent credential, so the damage from one compromised host is limited to forging events for that host only. Agents authenticate with a per-host secret (only its SHA-256 is stored server-side), enrollment tokens are single-use and expire in an hour, and all agent traffic requires HTTPS. Watchpost does not protect against an attacker who already controls the Watchpost server itself.
