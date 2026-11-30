# Watchpost

Zero-config intrusion alerts for solo developers, small teams and self-hosters.

Watchpost watches your servers for the signs of a *real* breach (a web app suddenly spawning a shell, a login after a password-guessing run, new SSH keys appearing) and sends one plain-English message to Telegram, Slack, Discord, email or a webhook, with buttons to **block the attacker's IP**, **kill the process** or **trust the behavior**. It learns what normal looks like on its own, so there are no rules to write and no bot-scan noise.

- **Install in under a minute.** One `docker compose up` for the server, one `curl | bash` line per protected host.
- **Quiet by design.** Failed logins and internet noise are counted, not alerted. Related events join one incident; repeats only bump a counter.
- **Contain from your phone.** Buttons in Telegram/Slack; signed links for email/Discord/webhooks. The chat message updates to show who acted and whether it worked.
- **Light.** Agent is stdlib + `psutil`, capped at 25% of one CPU and 200 MB by its systemd unit (typically about 1-2% CPU).
- **Private.** File contents and `.env` values are never read or uploaded. Command lines are redacted before leaving the host.

## Quick start

### 1. Run the server (a small VPS or any machine your servers can reach)

```bash
git clone https://github.com/<you>/watchpost && cd watchpost
cp .env.example .env        # set DOMAIN (and optionally WATCHPOST_ADMIN_PASSWORD)
docker compose up -d        # Caddy obtains an HTTPS certificate automatically
docker compose logs watchpost | grep -A1 password   # shown once if you did not set one
```

Open `https://<DOMAIN>`, sign in, and click **Add a server**.

<details><summary>Without Docker</summary>

```bash
pip install "watchpost[server]"        # or: pip install ".[server]" from a clone
export WATCHPOST_PUBLIC_URL=https://watchpost.example.com
export WATCHPOST_DATA_DIR=/var/lib/watchpost-server
watchpost server run --host 127.0.0.1 --port 8080   # put an HTTPS reverse proxy in front
```
</details>

### 2. Protect a host

The dashboard gives you a one-time command (valid one hour, single use):

```bash
curl -fsSL https://<DOMAIN>/install.sh | sudo bash -s -- --token wpe_xxxxxxxx
```

It installs a systemd service under `/opt/watchpost` (Python 3.9+, Linux), verifies the download checksum, enrolls the host, and starts a 24-hour learning period. Re-run the same command (without a token) to update. `--uninstall` removes everything.

### 3. Add a notification channel

Dashboard → **Notifications**. For Telegram: create a bot with @BotFather, message it once, paste the bot token and your chat ID. Buttons work through long-polling, so no public callback URL is required. Use **Send test** to verify.

## What it detects

| Scenario | Signal | Why it is low-noise |
|---|---|---|
| Web app / database compromise | `nginx`, `php-fpm`, `postgres`, ... (or anything listening publicly) starts a shell, downloader, netcat or inline interpreter | Obvious payloads (`curl \| sh`, `/dev/tcp`) alert instantly, even while learning; everything else must be *new* versus the learned baseline |
| Outbound exfiltration | Shell/netcat/tmp-dir binary connecting out, or a service reaching a never-seen destination; any access to cloud metadata (169.254.169.254 etc.) | Scoped to services and their children; chatty API clients are auto-detected and ignored |
| File & credential tampering | Changes to `/etc/passwd`, `shadow`, `sudoers`, `authorized_keys`, cron, `ld.so.preload`, `.env` files; unfamiliar reads of `shadow`, SSH private keys, `.env` | Expected admin tooling (`useradd`, `apt`, `git`, editors...) downgrades a change to a low audit entry |
| Successful brute force | Login success after 5+ failures from one IP in 10 minutes | Failures alone never alert |
| Anomalous admin access | Privileged login from a new country, new ISP/network or unusual hour versus the learned pattern | Scored; one weak signal is only a low alert |
| Tamper resistance | Agent heartbeat lost for 25 s | Pause alerts for planned maintenance from the dashboard |

Severity: `critical`/`high` are always delivered. `medium` and below respect your minimum severity and quiet hours.

## How it works

```
 protected host                              Watchpost server                 you
┌────────────────────┐   HTTPS (pull)      ┌──────────────────────────┐
│ agent              │ ── events ───────▶  │ correlate → incident     │ ──▶ Telegram / Slack /
│  processes  1 s    │ ── heartbeat 5 s ─▶ │ baseline + login scoring │     Discord / email / webhook
│  network    2 s    │ ◀─ commands ─────── │ SQLite · dashboard       │ ◀── button taps
│  files      3 s    │                     └──────────────────────────┘
│  auth log (live)   │
│ local queue (WAL)  │  events survive outages and restarts
└────────────────────┘
```

- The agent **only makes outbound HTTPS connections**; it works behind NAT. Containment commands ride on the 5-second heartbeat.
- Detection runs on the host (low latency, nothing sensitive uploaded). The server owns the baseline, correlation, enrichment and notifications.
- Events sharing a service or attacker IP within 30 minutes merge into one incident; only a *new* incident or a *severity escalation* notifies you.

## Configuration

Server environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `WATCHPOST_PUBLIC_URL` | `http://localhost:8080` | External URL; used in install commands and links. Use `https://` in production |
| `WATCHPOST_DATA_DIR` | `./data` | SQLite database and signing key |
| `WATCHPOST_ADMIN_PASSWORD` | generated | Seeds the dashboard password on first run; reset with `watchpost server set-password` |
| `WATCHPOST_LEARNING_HOURS` | `24` | Baseline learning period for new servers |
| `WATCHPOST_RETENTION_DAYS` | `90` | Closed incidents older than this are deleted |
| `WATCHPOST_GEO_PROVIDER` | `ipwho` | `none` disables country/ISP lookups (IPs are otherwise sent to ipwho.is, cached 30 days) |
| `WATCHPOST_TRUST_PROXY` | `0` | Set `1` behind a reverse proxy so rate limits see real client IPs |
| `WATCHPOST_HOST` / `PORT` | `127.0.0.1` / `8080` | Bind address |

Agent settings live in `/etc/watchpost/agent.json` (`extra_services`, `trusted_processes`, polling intervals, `brute_force_threshold`). Restart with `systemctl restart watchpost-agent`.

**Slack buttons:** use an Incoming Webhook from a Slack app, add the app's signing secret to the channel, and set the app's Interactivity request URL to `https://<DOMAIN>/api/v1/integrations/slack/interact`.

## Security notes

- Always serve the server over HTTPS; agents refuse `http://` (except localhost) and the dashboard warns you.
- Dashboard: single admin account, scrypt password hash, `HttpOnly` + `SameSite=Strict` cookie, CSRF header check, login rate limiting, strict CSP.
- Agents get a per-host secret (stored hashed). Removing a server in the dashboard revokes it immediately.
- Active response is validated: only public IPs can be blocked (never the host itself or the Watchpost server); a kill verifies PID + start time so a reused PID is never hit; no shell is ever invoked.
- Telegram groups: set **Allowed user IDs** on the channel, otherwise any member of the chat can press the buttons.
- IP blocks use an `nft` table named `watchpost` (or `iptables`) and are re-applied when the agent restarts. Undo with `nft delete table inet watchpost`.
- Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Known limitations (please read)

This is host-level detection built on `/proc`, sockets and logs, not a kernel sensor.

- Process and connection monitoring is **polling-based** (1 s / 2 s). A process or connection that lives for less than a poll interval can be missed. Netlink/eBPF-based sensing is the main roadmap item.
- Reads of secret files are caught via command lines and open file descriptors, so a very fast read by a process that exits immediately may be missed. File **changes** are detected reliably (stat-based).
- Processes inside containers are visible from the host, but container-aware lineage is basic; service detection works best with well-known service names or listening ports.
- A host-level attacker with root can stop the agent. Watchpost will tell you within ~25 seconds (and `Restart=always` revives it), but it cannot prevent it.
- Whether a connection or login is "unusual" depends on what happened during learning. Run learning on a representative workload; use *Re-learn behavior* after big architecture changes.
- Linux with systemd only. One admin account per server.

## Development

```bash
pip install -e ".[dev]"
pytest -q && ruff check src tests
WATCHPOST_ADMIN_PASSWORD=dev-password-1 watchpost server run      # dashboard on :8080
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under MIT.
