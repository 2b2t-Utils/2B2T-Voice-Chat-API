# Deploying the relay on a droplet

## Droplet size

**1 vCPU / 2 GB RAM** (DigitalOcean basic, ~$12/mo) is plenty; the $6 1 GB tier also runs the relay alone. CPU is
never the limit (AES-GCM on a few thousand packets/s), RAM is ~150-250 MB for the relay (heap capped at 256 MB)
plus ~40 MB for Caddy, and there's no state on disk. **Outbound bandwidth is the real budget:** every
speaker->listener pair costs ~65-80 kbps, about 36 MB per hour of *actual talking* (SVC sends nothing while you're
silent). With proximity chat you only send to players near you, so a crew uses a few percent of a 2 TB plan.

Pick the region closest to **your players**: voice goes player -> relay -> player and never touches the Minecraft
server.

Status: the cloud-init parses and its embedded files are byte-identical to `deploy/`, and the installer has been
dry-run with its generated config booting the relay. Neither has run on a real droplet yet.

## Cloud-init (recommended: set up at creation)

1. Copy [deploy/cloud-init.yaml](../deploy/cloud-init.yaml) and change `vc.example.com` in its `runcmd` to your
   relay's DNS name. It's the only edit. (To add your own setup, append to its `packages` / `write_files` /
   `runcmd`. It contains no secrets.)
2. Create the droplet (Ubuntu 24.04) and paste the file into **Advanced options -> Add initialization scripts (user
   data)**.
3. Point the DNS name at the droplet's IP (A record). Caddy fetches the TLS certificate as soon as it resolves. If
   you set DNS late, `systemctl reload caddy` retries right away.
4. Upload the relay jar (from `./build.sh`, or the `vcrelay-jar` artifact of any CI run):
   ```bash
   scp build/vcrelay.jar root@vc.example.com:/opt/vcrelay/incoming/
   ```
   A systemd path unit installs it atomically and starts the relay within a second. Upgrades use the same command.
5. Check: `curl https://vc.example.com/healthz` prints `ok`. Players' clients connect to
   `wss://vc.example.com/v1/control`: build the client with that address built in (each client's README says where it
   goes), or have players set it in the client's config.

The jar isn't embedded because DigitalOcean caps user data at 64 KiB and the jar is ~115 KB. Pulling it from the
private repo would mean putting a GitHub token into user data, which anything on the droplet can read.
`deploy/cloud-init.yaml` is generated from the other files in `deploy/` by `deploy/make-cloud-init.sh` (CI fails if
it's stale). Progress and errors on the droplet: `/var/log/cloud-init-output.log`.

## 2b2t-only enforcement

Two checks, both on the relay, so players can't switch them off:

- `servers.allowed=2b2t.org` refuses any other server name before login.
- `presence.enabled=true` only lets voice flow between players who are on 2b2t's main server right now, according to
  2b2t.vc's public live tab list. That catches modified clients that lie about the server name. It's
  non-invasive: it only downloads the public list and sends nothing about players. If 2b2t.vc is down for 5 minutes,
  it fails open and voice keeps working. `journalctl -u vcrelay` shows `presence: enforcing, N players online ...`
  and the 5-minute stats lines.

## Hardening the droplet

The droplet's IP is public by necessity. Players resolve your relay's domain to send voice, and UDP can't go through a free
proxy such as Cloudflare's. So:

- **Give the relay its own droplet.** Anyone who uses the relay can find its IP. If someone DDoSes it, anything else on
  that box goes down too (a game proxy, say, and your 2b2t queue position with it). The relay alone fits the $6 tier.
- **SSH keys only.** Create the droplet with an SSH key, and keep `PasswordAuthentication no` in `/etc/ssh/sshd_config`.
- **Firewall:** open only 22/tcp, 80/tcp, 443/tcp and 24454/udp (DigitalOcean cloud firewall, or ufw). The relay's
  own 8080 listens on loopback only.
- The relay runs as an unprivileged user in a hardened systemd sandbox with no stored secrets. TLS keys live with
  Caddy. A compromised relay can't log into anything as its players (see the control protocol, "Why the client
  derives the serverId itself").

## Installer (an existing droplet)

1. **DNS:** point an A record (e.g. `vc.example.com`) at the droplet. TLS can't be issued until this resolves.
2. **Get the repo onto the droplet.** It's private, so either `git clone` with your GitHub credentials, or copy it:
   `scp -r 2b2t-voice-chat root@<droplet>:`. A prebuilt `vcrelay.jar` is attached to every CI run (Actions tab ->
   run -> `vcrelay-jar`); put it at `build/vcrelay.jar` or pass `--jar`. Without one, the script builds it.
3. **Run the installer:**
   ```bash
   cd 2b2t-voice-chat
   sudo bash deploy/install.sh --domain vc.example.com
   ```
   Players must use exactly that name in `relay_url` (`wss://vc.example.com/v1/control`): logins are bound to it.
   It installs Java 21 + Caddy, creates a `vcrelay` system user, writes `/etc/vcrelay/relay.properties` (only if
   it doesn't exist yet), installs the systemd unit and a Caddyfile for TLS, adds ufw rules, starts everything and
   checks `http://127.0.0.1:8080/healthz` and `https://vc.example.com/healthz`. At the end it prints the
   relay URL players' clients connect to.

   Options: `--servers "2b2t.org"` (MC servers this relay serves), `--voice-port 24454`, `--jar path`,
   `--dry-run` (print every step, change nothing).
4. **Firewall:** the script adds ufw rules for 80/tcp, 443/tcp and the voice UDP port, but **won't enable ufw for
   you** (a non-default SSH port would lock you out). If ufw is off and SSH is on 22: `ufw allow OpenSSH && ufw enable`.
   With a DigitalOcean cloud firewall, open the same ports there.

**Upgrading:** pull or copy the new code (or jar) and re-run the same command. The jar is replaced and the service
restarted. Your config is never overwritten.

Ubuntu 22.04 has no `caddy` package. Add [Caddy's apt repo](https://caddyserver.com/docs/install#debian-ubuntu-raspbian)
first, then run the installer.

## What the installer does (manual install)

1. **Java + Caddy:** `apt install -y openjdk-21-jre-headless caddy`
2. **Relay:**
   ```bash
   useradd --system --no-create-home --shell /usr/sbin/nologin vcrelay
   mkdir -p /opt/vcrelay /etc/vcrelay
   cp build/vcrelay.jar /opt/vcrelay/          # built with ./build.sh
   cp deploy/relay.properties.example /etc/vcrelay/relay.properties
   nano /etc/vcrelay/relay.properties      # set voice.public_host, servers.allowed, servers.aliases
   cp deploy/vcrelay.service /etc/systemd/system/
   systemctl daemon-reload && systemctl enable --now vcrelay
   journalctl -u vcrelay -f                # expect "vcrelay up: ..."
   ```
3. **TLS:** copy `deploy/Caddyfile` to `/etc/caddy/Caddyfile`, replace `vc.example.com`, `systemctl reload caddy`.
4. **Firewall:** `ufw allow 80/tcp && ufw allow 443/tcp && ufw allow 24454/udp`. Port 80 is only for Let's
   Encrypt. The relay's own 8080 stays on loopback, so don't open it.
5. **Check:** `curl https://vc.example.com/healthz` should print `ok`.

Clients then use `wss://vc.example.com/v1/control` for control and UDP to `vc.example.com:24454` for voice. The relay
tells them the UDP address itself (via `voice.public_host`), so a client only needs the wss URL.

Every setting is documented in [deploy/relay.properties.example](../deploy/relay.properties.example). A bad config exits
with code 2, and systemd won't restart-loop on it.
