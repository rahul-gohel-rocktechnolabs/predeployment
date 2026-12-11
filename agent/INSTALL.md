# Installing the server script (`magento_inspector.py`)

The script runs on the client's Magento server. Every minute (cron) it asks the dashboard
"is there anything to collect?". If yes, it reads the requested Magento files and the server's software versions
and sends them back over HTTPS. **The dashboard never connects to the client server**; the script only makes
outgoing HTTPS calls.

## What it does and does not do

| Does | Never does |
|---|---|
| Reads files inside the Magento root, only the ones requested | Write, delete, rename or chmod files; create temp files |
| Sends the full content + SHA-256 of those files | Send `app/etc/env.php`, `.env`, `auth.json`, keys, `.git/` |
| Runs a fixed list of version commands (`php -r`, `composer --version`, `nginx -v`, `dpkg-query`, …) | Run commands sent by the dashboard, or use a shell |
| Reads non-secret settings from `env.php` (mode, cache/session type, search engine) via PHP | Send database/Redis/RabbitMQ hosts, passwords or the crypt key |
| Reports what it cannot find as `unavailable` | Guess |

Requirements: **Python 3.6 or newer** (standard library only, no `pip install`), outgoing HTTPS to the dashboard.
The commands below are for Ubuntu/Debian; RHEL/AlmaLinux/Rocky differences are noted.

## 1. Generate a token in the dashboard

Magento Projects → open the project → **Script** on the environment row → **Generate token**.
Copy it; it is shown only once. (Lost it? **Rotate** creates a new one and disables the old one.)

## 2. Create a read-only user

The script should not run as root or as the web server user. Create a system user that can only *read* the Magento files:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mar-agent
sudo usermod -aG www-data mar-agent      # the group that owns the Magento files (RHEL: nginx or apache)
```

Check it can read the code: `sudo -u mar-agent ls /var/www/magento/app/etc/config.php`.
If the files are not group-readable, ask the server admin. Don't loosen permissions just for the script;
unreadable files are reported as "No permission".

## 3. Install the script and config

Download `magento_inspector.py` from the Script dialog (or copy `agent/magento_inspector.py` from this repo) to the server, then:

```bash
sudo mkdir -p /opt/magento-ai-review /etc/magento-ai-review
sudo install -m 755 magento_inspector.py /opt/magento-ai-review/
sudo cp agent.ini.example /etc/magento-ai-review/agent.ini     # or paste the block shown in the dialog
sudo nano /etc/magento-ai-review/agent.ini                     # set api_url and magento_root
```

## 4. Save the token

```bash
sudo nano /etc/magento-ai-review/agent.token        # paste the token, save
sudo chown mar-agent: /etc/magento-ai-review/agent.token
sudo chmod 600 /etc/magento-ai-review/agent.token
```

Pasting into an editor (instead of `echo token > file`) keeps the token out of the shell history.

## 5. Test

```bash
# Offline: show the server information it would send (nothing is sent)
sudo -u mar-agent python3 /opt/magento-ai-review/magento_inspector.py --print-environment

# Offline: check the path rules (these two must be refused)
sudo -u mar-agent python3 /opt/magento-ai-review/magento_inspector.py --check composer.json ../../etc/passwd app/etc/env.php

# Online: connect and register. It prints the client / project / environment names
sudo -u mar-agent python3 /opt/magento-ai-review/magento_inspector.py --register
```

If the Magento root in the config differs from the one in the dashboard, `--register` warns you.

## 6. Run it every minute

```bash
echo '* * * * * mar-agent /usr/bin/env python3 /opt/magento-ai-review/magento_inspector.py --once 2>&1 | logger -t magento-ai-review' \
  | sudo tee /etc/cron.d/magento-ai-review
```

- Logs go to the system log: `journalctl -t magento-ai-review` (or `grep magento-ai-review /var/log/syslog`).
- Two runs never overlap (the script locks itself; no lock file is created).
- Alternative to cron: `--loop` keeps running and polls every minute (e.g. under systemd).

Then in the dashboard: **Script → Last collection → Test collection**. Within a minute the status becomes
*Completed* and shows three files and the server information. The environment shows **Online**.

## Updating, rotating, removing

- **New script version**: replace `/opt/magento-ai-review/magento_inspector.py`, nothing else.
- **Rotate the token** (staff change, suspected leak): dashboard → Rotate → put the new token in `agent.token`.
- **Remove**: dashboard → Revoke, then `sudo rm -r /etc/cron.d/magento-ai-review /opt/magento-ai-review /etc/magento-ai-review && sudo userdel mar-agent`.

## Troubleshooting

| Message | Meaning / fix |
|---|---|
| `Script token is invalid or revoked` (HTTP 401) | Token was rotated/revoked, or pasted wrong. Generate a new one. |
| `api_url must use https://` | Plain http is only allowed for `localhost` during development. |
| `CERTIFICATE_VERIFY_FAILED` | The dashboard's certificate isn't trusted on this server. Fix the certificate, or set `ca_file`. Verification can't be turned off. |
| `the dashboard answered with a redirect` | `api_url` is wrong (e.g. `http://` redirecting to `https://`, or missing `/api`). |
| `magento_root … is not a directory` | Wrong path, or `mar-agent` can't enter the folder. |
| Files show **No permission** | `mar-agent` can't read them; check group membership and file modes. |
| Files show **Refused** | Path outside the Magento root, a symlink pointing outside it, or a secrets file. This is intended. |
| Status stays **Offline** in the dashboard | Cron isn't running the script; check `/etc/cron.d/magento-ai-review` and the log. |
| PHP values look wrong | They come from the PHP **CLI**. If FPM uses another version, set `php_binary` to it. |
