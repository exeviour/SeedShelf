# SeedShelf

A torrent index: accounts, search, upload and download of .torrent files, magnet links, seeder/leecher
counts, moderation, legal pages and backups. It stores torrent metadata only, never the shared files.
Pure Python 3 (no packages to install), SQLite database.

## Try it locally
    python3 app.py            # http://127.0.0.1:8000

Register an account, then use "Share a torrent". To get moderator rights, start with
`ADMIN_USERS=yourname python3 app.py` (the name must be registered on the site).

## Put it online (VPS + domain + HTTPS)

You need: a small Linux VPS (1 GB RAM is plenty, Ubuntu 22.04/24.04) and a domain name.
Check the provider's acceptable-use policy first, because some refuse torrent sites.

1. **DNS:** point your domain's A record at the server's IP address.
2. **Log in and install Caddy** (https://caddyserver.com/docs/install#install). Python 3 is already on Ubuntu.
3. **Copy the project** to `/opt/seedshelf`, then:

        sudo useradd -r -s /usr/sbin/nologin seedshelf
        sudo chown -R seedshelf:seedshelf /opt/seedshelf

4. **Edit `seedshelf.service`:** set `ADMIN_USERS` (the username you will register), `CONTACT_EMAIL`,
   and optionally `LEGAL_JURISDICTION`. Then:

        sudo cp /opt/seedshelf/seedshelf.service /etc/systemd/system/
        sudo systemctl daemon-reload
        sudo systemctl enable --now seedshelf

5. **HTTPS:** put your domain in `Caddyfile`, then:

        sudo cp /opt/seedshelf/Caddyfile /etc/caddy/Caddyfile
        sudo systemctl reload caddy

   Caddy gets and renews the certificate by itself. Visit `https://yourdomain`.
6. **Register your admin account** on the live site using the exact name from `ADMIN_USERS`. The Moderation page
   (`/admin`) will appear in the menu.
7. **Firewall:** allow only ports 22, 80 and 443 (`sudo ufw allow OpenSSH && sudo ufw allow 80,443/tcp && sudo ufw enable`).

## Backups
    sudo -u seedshelf python3 /opt/seedshelf/app.py backup /opt/seedshelf-backups

This writes a consistent `seedshelf-backup-<date>.tar.gz` (database + torrents) and keeps the newest 14.
Run it daily with cron (`sudo crontab -u seedshelf -e`):

    15 3 * * * cd /opt/seedshelf && python3 app.py backup /opt/seedshelf-backups

Copy the backup folder off the server now and then (another machine or cloud storage).

## Moderation (day to day)
- **Approval queue:** non-admin uploads stay hidden until you approve them on `/admin`.
  Set `REQUIRE_APPROVAL=0` to publish immediately (not recommended for a public site).
- **Reports:** after `HIDE_AFTER_REPORTS` reports (default 3) a torrent is hidden automatically until you
  dismiss the reports or delete it.
- **Copyright notices:** the `/takedown` form hides the named torrent straight away and lists the notice on `/admin`
  for you to handle. Act on these promptly and terminate repeat infringers.

## Settings (environment variables)
| Variable | Purpose |
|---|---|
| `HOST`, `PORT` | Bind address (default 127.0.0.1:8000; leave it behind Caddy) |
| `ADMIN_USERS` | Comma-separated moderator usernames. Without it nobody can moderate and uploads publish immediately |
| `CONTACT_EMAIL` | Shown on the Terms, Privacy and Takedown pages |
| `LEGAL_JURISDICTION` | Optional, adds a governing-law line to the Terms |
| `REQUIRE_APPROVAL` | `1` (default) = review uploads first |
| `HIDE_AFTER_REPORTS` | Reports before auto-hide (default 3) |
| `SECURE_COOKIES=1` | Required when served over HTTPS |
| `TRUST_PROXY=1` | Required behind Caddy/nginx (correct client IPs for rate limits) |
| `SCRAPE_INTERVAL` | Seconds between tracker scrapes (default 1800) |

## Updating the site
Copy the new `app.py` over the old one and run `sudo systemctl restart seedshelf`. The database upgrades itself.

## Before you announce it
- The Terms and Privacy pages are plain-language templates, not legal advice. Have a lawyer in your country look at them,
  and check local rules on operating a torrent index.
- Keep the content focus on material you can legally index (open-source software, public domain, Creative Commons).
- Leave `ALLOW_PRIVATE_TRACKERS` unset in production (it protects the server from being used to probe your network).

## Scaling later
SQLite with `LIKE` search is fine for tens of thousands of torrents. When search slows down, try SQLite FTS5 first;
move to PostgreSQL (+ Meilisearch for typo-tolerant search) when you need several app servers or hundreds of thousands of rows.
