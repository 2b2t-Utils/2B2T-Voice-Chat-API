# 2B2T-Voice-Chat-API

Brought to you by dynamica!

## An Api for self hosting made to be paired with any of the following examples:

Standalone Voice Chat jar: https://github.com/2b2t-Utils/2B2T-Voice-Chat-Mod

Client Example: https://github.com/2b2t-Utils/2B2T-VCVey-

Meteor Addon: https://github.com/2b2t-Utils/Meteor-Voice-Chat-Addon

Rusher Plugin: https://github.com/2b2t-Utils/Rusher-Voice-Chat-Plugin

## What it is

**Proximity voice chat for Minecraft servers that don't have it** (built for 2b2t). This API is the relay: a small
server you run on any VPS. Players connect to it from one of the examples above and hear the players near them in
game, and nobody else. It speaks the [Simple Voice Chat](https://modrinth.com/plugin/simple-voice-chat) (SVC) voice
protocol (AES-128-GCM, Opus, compatibility version 20) and contains no SVC code.

The repo has the relay server, the wire codec, and the Minecraft-free client core every example builds on.

## How it works

```
 player A                          your relay (VPS)                         player B
 client mod --- wss://.../v1/control ---> login, routing, presence <--- wss --- client mod
     \                                       |                                  /
      `---------- UDP :24454 (end-to-end encrypted Opus) --- relay --- UDP -----'
```

- **Login:** the client proves the player's Minecraft account to Mojang, bound to your relay's name, exactly like
  joining an online-mode server. The access token never leaves the player's PC.
- **Proximity:** each client reports which players it has loaded, and roughly how close (within 24 / within 48 blocks,
  never coordinates). The relay only forwards voice between two players who both report each other in range, so a
  modified client can't listen in from outside your render distance.
- **Which server:** the relay only serves the Minecraft servers you allow (`servers.allowed`). For 2b2t it also checks
  2b2t's public live player list, so only players really on the main server get voice.
- **End-to-end:** each speaker seals its voice with its own key, which its client hands only to the players it sees in
  range, signed with the account's Mojang chat key. Only that key's public half leaves the game. The relay forwards
  ciphertext and can't listen in, even though it routes everything. It does still see who is near whom and when they
  talk.

## Requirements

| | |
|---|---|
| Server | a VPS with a public IP, Ubuntu 24.04. 1 vCPU / 1 GB RAM is plenty ([docs/deploy.md](docs/deploy.md) has sizing) |
| Domain | a domain or subdomain you can point at the server, e.g. `vc.example.com` |
| Your PC | JDK 21 or newer, to build the relay. Nothing else: the build downloads nothing |
| Ports | `22/tcp`, `80/tcp`, `443/tcp` and `24454/udp` open on the server |

## Setup guide

Everywhere below, replace `vc.example.com` with your own domain.

### 1. Build the relay

```bash
./build.sh            # -> build/vcrelay.jar      (Windows PowerShell: .\build.ps1)
./build.sh test       # optional: the full test suite
```

### 2. Create the server

**New VPS (recommended):** copy [deploy/cloud-init.yaml](deploy/cloud-init.yaml), change `vc.example.com` in its
`runcmd` to your domain, and paste it as "user data" when you create the server (DigitalOcean: Advanced options, Add
initialization scripts). It installs Java, Caddy (automatic HTTPS) and the relay service, then reboots once.

**Existing Ubuntu server:** copy this repo onto it and run:

```bash
sudo bash deploy/install.sh --domain vc.example.com --jar-later
```

### 3. Point your domain at it

At your domain registrar, create an **A record** for your domain (host `@` for the bare domain, or e.g. `vc` for a
subdomain) pointing at the server's IP. Remove any parking or "default site" records for that name, including **AAAA**
records. Caddy fetches the HTTPS certificate as soon as the name resolves (`sudo systemctl reload caddy` retries right
away).

### 4. Upload the relay

```bash
scp build/vcrelay.jar root@vc.example.com:/opt/vcrelay/incoming/
```

It goes live within a second, and the same command upgrades it later. Check it:

```bash
curl https://vc.example.com/healthz          # prints: ok
```

### 5. Lock down and configure

- **Firewall:** allow only the ports above (ufw or your provider's firewall), use SSH keys only, and give the relay a
  server of its own ([docs/deploy.md](docs/deploy.md), "Hardening the droplet").
- **Settings** live in `/etc/vcrelay/relay.properties`. Every key is documented in
  [deploy/relay.properties.example](deploy/relay.properties.example). After a change, run
  `sudo systemctl restart vcrelay`. The ones you're most likely to touch:
  - `servers.allowed`: the Minecraft servers your relay serves (default `2b2t.org`);
  - `presence.enabled`: the 2b2t main-server check. Set it to `false` for any server other than 2b2t;
  - `groups.enabled`: SVC group calls (default off: proximity only).
- **Logs:** `journalctl -u vcrelay -f`.

### 6. Give players a client

Pick one of the examples above and build it with your relay's address (each README says where it goes). Players
install it, join the server, and chat shows `connected to voice relay vc.example.com`. Each player installs only one:
two clients logged into the relay as the same player keep kicking each other.

### Troubleshooting

| Symptom | Likely cause |
|---|---|
| `healthz` doesn't answer | DNS doesn't point at the server yet, or 80/443 are blocked |
| `can't reach the voice relay` | the domain still resolves to an old address (parking page, DNS cache) |
| connected, but voice never starts | `24454/udp` is blocked on the server or its cloud firewall |
| `voice turns on once you're on 2b2t's main server` | expected while in 2b2t's queue (presence check) |
| `this voice relay doesn't serve this server` | add the server to `servers.allowed` |
| `session expired please restart` | Mojang refused the game's login session: restart the game |
| `end-to-end voice needs your account's Mojang chat key` | the game has no chat key for the account: a mod like No Chat Reports blocks it (the message names it when it's installed), chat is turned off in the account's Microsoft settings, or Mojang is unreachable. Nobody can hear that player until it has one; the client keeps trying and says `end-to-end voice is on` once it works |
| you're connected but nobody hears anyone | run the client's debug command (`/vc debug` in the VC Mod, `.vc debug` in the Meteor addon, the Rusher plugin and the client example, `/vcbridge debug` with the Voice Chat Bridge). It shows whether you have an end-to-end identity, whether your game can check Mojang's signatures, why each nearby player's identity was accepted or turned down, and how far your PC's clock is from the relay's |
| `voice relay and this mod are different versions` | the relay or the client is from before end-to-end voice: update the older one |

## Writing your own client

To add voice chat to your own client, start from the Client Example's porting guide. To write a client from scratch,
[docs/control-protocol.md](docs/control-protocol.md) has everything it needs. The Minecraft-free core in `shim/`
(`RelayLink`, `E2e`, `SafeText`, `ServerMatcher`, `ShimConfig`) does the relay side for you: the login, end-to-end
encryption, the hostile-relay checks and reconnects. Your client implements `ProfileKeys`, which lets the game sign the
session's voice identity with its chat key (the core never gets the private key), and runs every microphone frame
through `seal` and every sound frame through `open`. For a debug command, `RelayLink.debugLines(...)` and
`clockOffsetMillis()` give the readout the official clients show.

## Build guide

Only a JDK 21+ is needed. Nothing is downloaded.

```bash
./build.sh               # relay: build/vcrelay.jar
./build.sh test          # relay, codec and client-core tests
```

On Windows PowerShell use `.\build.ps1` and `.\build.ps1 test`.

The differential test checks the codec byte for byte against SVC's own classes. It needs the SVC Bukkit jar and the
netty 4.2 jars every Minecraft install has under `.minecraft/libraries/io/netty`:

```bash
N=~/.minecraft/libraries/io/netty
./build.sh diff voicechat-bukkit-2.6.28.jar \
  $N/netty-buffer/4.2.7.Final/netty-buffer-4.2.7.Final.jar \
  $N/netty-common/4.2.7.Final/netty-common-4.2.7.Final.jar \
  $N/netty-codec-base/4.2.7.Final/netty-codec-base-4.2.7.Final.jar
```

Re-run it on every SVC update: if SVC changes a packet or its compatibility version, this is what fails. GitHub
Actions runs `build.sh test` and the cloud-init drift check on every push.

## Layout

```
codec/                 the SVC + relay wire codec (vcrelay.codec), no dependencies
relay/                 the relay server (vcrelay.relay), plus end-to-end and security tests with fake clients
shim/                  the Minecraft-free client core every client builds on (vcrelay.shim)
tools/svc-diff/        differential test: our codec against SVC's real classes, byte for byte
deploy/                cloud-init.yaml, install.sh, systemd units, Caddyfile, example config
docs/                  control protocol, deploy guide, the SVC protocol teardown
build.sh / build.ps1   build scripts (JDK 21+, no downloads)
```

## Docs

- [docs/deploy.md](docs/deploy.md): running the relay: sizing, cloud-init, installer, hardening
- [docs/control-protocol.md](docs/control-protocol.md): the relay protocol, routing rules, security model, and what a
  client must do
- [docs/svc-protocol-analysis.md](docs/svc-protocol-analysis.md): the SVC 2.6.28 teardown everything is built from

## License

MIT, see [LICENSE](LICENSE).
