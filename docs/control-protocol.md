# vcrelay control protocol (v2)

The contract between the relay and a client. The voice plane (UDP) is stock SVC and is described in
[svc-protocol-analysis.md](svc-protocol-analysis.md) §4.

**Transport:** one websocket per player, binary frames only (text -> close 1003). The server pings every 15 s and drops
connections idle for 45 s. Max frame size: `control.max_frame_bytes`.

**Framing:** every message is `utf(64) channel` followed by the payload. Types are Minecraft `FriendlyByteBuf`:
VarInt-prefixed UTF-8 strings, big-endian ints, UUID as two big-endian longs. `optional X` = `bool present` + `X`.

**Handshake:**

```
client -> vcrelay:hello      int protocol(=2), utf(64) clientVersion, utf(255) mcServerHost, optional utf(128) resumeToken
       <- vcrelay:challenge  utf(64) nonce, utf(255) relayHost      (skipped if the resume token is valid)
       client: serverId = MojangHash.relayServerId(<host of the relay_url it dialled>, nonce)
                        = minecraftHexSha1("vcrelay-auth:" + host + ":" + nonce)
               then Mojang joinServer(profile, accessToken, serverId), the same call vanilla makes for an
               online-mode server. The access token goes to Mojang only.
client -> vcrelay:verify     utf(16) username
       <- vcrelay:auth_ok    uuid player, utf(16) name, utf(128) resumeToken, long expiresAtMillis
```

The relay computes the same serverId from **its own** configured name (`auth.relay_host`, by default the host of
`voice.public_host`) and calls `hasJoined`, so a player can only be authenticated as an account they own. Logging in
again with the same account kicks the older session (`replaced`, close 4000). Unauthenticated connections are closed
after `auth.handshake_timeout_seconds` (`auth_timeout`). Mojang lookups are capped relay-wide (10/s, 8 at once).

**Why the client derives the serverId itself:** if it passed on a serverId the relay chose, a hostile or hacked relay
could send the hash of a real Minecraft login it's doing in the background (to 2b2t, say). The player's client would
vouch for it, and the attacker would be logged into 2b2t as that player. What a client hashes here can never
equal what a Minecraft login hashes. A login hashes `serverIdString + 16-byte sharedSecret + the server's ~160-byte
binary public key`. The client hashes printable text: `vcrelay-auth:` + the host it dialled + `:` + a hex nonce of
at most 64 characters, which the client enforces. A binary public key can't fit into that, and a SHA-1 collision across
two such different formats isn't feasible. Keep it that way: don't switch the nonce to raw bytes and don't drop the
host. Binding the host also means a challenge passed on from another relay is worthless. `relayHost` in the challenge is never hashed. A client only compares it with the host it
dialled, and stops with a clear message when they differ (`RelayTests.testRelayedChallengeCannotImpersonateYou`).

**After `auth_ok`, `voicechat:*` messages pass through as-is.** Payloads are byte-identical to SVC's plugin messages,
so a client built on Simple Voice Chat (like the Voice Chat Bridge) just moves bytes between SVC's network handler and
the websocket:

| Direction | Channels |
|---|---|
| client -> relay | `voicechat:request_secret`, `update_state`, `create_group`, `set_group`, `leave_group` |
| relay -> client | `voicechat:secret`, `state`, `states`, `remove_state`, `add_group`, `remove_group`, `joined_group` |

`voicechat:secret` carries the relay's UDP endpoint as `voiceHost`, and from there official SVC does the UDP side by
itself, unmodified.

**Groups** (`create_group` / `set_group` / `leave_group`) only exist when the relay sets `groups.enabled=true`. The
default deployment is proximity chat only: `voicechat:secret` says `groupsEnabled=false`, so SVC disables its group
UI, and group requests get `groups_disabled`.

**Proximity:**

```
client -> vcrelay:visible   varint n, n x (uuid player, float distance)     (n <= 512, at most visibility.max_entries kept)
```

Clients send this twice a second, and only while voice is connected and voice chat isn't disabled. It is coarse on
purpose. It lists only players **within voice range**, and only as a band: the whisper distance (24) if they're within
whisper range, the voice distance (48) otherwise. Nobody further away is listed: distance is symmetric, so they couldn't
hear each other anyway. No exact distances, nothing to triangulate, and never coordinates. A report older than `visibility.max_age_ms` counts as "I see nobody". Routing rule: A's voice
reaches B only if **B reports A within range** (48, or 24 when whispering) **and A reports B at all**. One-sided claims
get nothing, so you can't eavesdrop by lying. As a side effect, nobody can hear someone their own client wouldn't render
anyway (SVC drops audio from unloaded entities).

**Who can hear you:** the relay forwards your voice to a player only if **your own client** reports that player within
range (48 blocks, 24 when whispering) **and** they report you. Your client measures the distance from the positions
the Minecraft server sends it, for players it has loaded. So a player outside your render, or beyond voice range, never
hears you, whatever their (modified) client claims about distances. This is enforced by the relay, not by the clients
(`RelaySecurityTests.testFarAwayEavesdropperHearsNothing`). What no relay can prevent: someone who really is near you
recording what they hear.

**Errors:** `vcrelay:error` = `utf(64) code, utf(512) message`. Codes: `unsupported_protocol`, `expected_hello`,
`expected_verify`, `bad_server`, `server_not_allowed`, `bad_username`, `auth_failed`, `replaced`, `bad_payload`,
`rate_limited`, `unexpected`, `incompatible_version`, `groups_disabled`, `invalid_group`, `too_many_groups`,
`unknown_group`.

## What a client has to do

Implemented by the client core in `shim/` (`RelayLink`), which the client mods build on. Any other client
implementation has to:

1. Stop SVC's `voicechat:*` plugin messages from reaching the Minecraft server, and route them to the websocket
   instead. On 2b2t nothing voice-related should ever touch the game connection.
2. Feed `voicechat:*` frames from the websocket into SVC's client packet handlers as if they came from the server.
3. Run the hello/challenge/verify handshake using the game's own session service (no token handling of its own), and
   reconnect with the resume token.
4. Report `vcrelay:visible` from the loaded entity list.
5. Treat `replaced`, `server_not_allowed`, `unsupported_protocol`, `bad_server` and `bad_username` as final (don't
   reconnect until the next server join), and back off exponentially on everything else.
6. After a reconnect the relay has forgotten the voice session: request a new secret (the Voice Chat Bridge re-runs SVC's join flow).

## Security model

- **Identity:** Mojang `hasJoined`, bound to the relay's name (above). Nobody can claim an account they don't own,
  and a relay can't misuse your login. `insecure_offline` exists only for tests and logs a loud warning.
- **Voice:** a per-session 16-byte AES-GCM key handed out over the (TLS) control channel, the UDP address is bound on
  first authenticate, and the relay never answers an unauthenticated datagram. On top of stock SVC, the relay drops
  **replays**: it remembers the IVs of recent datagrams (every genuine one has a fresh random IV) and keeps a
  per-connection window over mic sequence numbers that still allows a client to restart its mic from 0. At most
  `limits.voice_sessions_per_ip` voice sessions can be bound to one IP address.
- **Resume tokens:** a reconnect within a play session (a network blip) skips the Mojang round trip with a token
  that is single use, rotated on every resume, one per account, valid 10 minutes, and only accepted from the address it
  was issued to (IPv6: the /64). Anything else gets a full Mojang login. A leaked token stops working as soon as its
  owner reconnects.
- **Privacy:** no coordinates are ever sent. States go only to yourself, your group, and mutually visible players.
  Group membership is shown only to fellow members. Recording is off by default.
- **Abuse limits:** sessions per IP (IPv6 per /64) and for the whole relay, Mojang logins per address per minute,
  control messages/s, pings/s, mic packets/s, Opus <= 1275 bytes, packet <= 2048 bytes, groups per server, visibility
  entries, a 20 s login deadline. Websocket upgrades from browsers (an `Origin` header) are refused, so a web page
  can't use its visitors to open connections. A client that stops reading is dropped after 10 s of blocked writes
  and can never stall other sessions. Whisper and voice range need both players' reports to agree.
- **Scoping:** players only ever hear players who reported the same MC server host (after `servers.aliases`).
- **IP addresses:** all voice goes through the relay. There's no peer-to-peer, so players never learn each other's
  IPs. Only whoever runs the relay sees them (in its logs, for rejected or failed connections).

## Custom clients

The protocol is open. Anyone can use their own build or write their own client module (Meteor addon, RusherHack
plugin, ...), and the relay assumes every client is hostile. A modified client **can't**:

- log in as an account it doesn't own, or get another player's client to vouch for it;
- hear someone whose client doesn't have it loaded: audio needs the *listener* to report the speaker in range **and**
  the *speaker* to report the listener at all;
- broadcast to players who aren't near it, for the same reason;
- learn anyone's IP, coordinates or exact distance. The relay never forwards distances: every sound packet carries
  the fixed range (48 or 24);
- crash or wedge the relay: every input is length-checked, rate-limited and time-limited, and nothing is ever
  answered before authentication.

What it **can** do, like with any voice chat: record what it legitimately hears, and lie about its own distance. That
stretches its hearing from 48 blocks up to the distance at which the speaker's client still has it loaded (the
server's entity-tracking range), never further. It also sees which nearby players use the relay, but it already sees
those players in-game.

**Which Minecraft server:** the relay enforces `servers.allowed` itself, on every connection, before login, so
editing a client's config changes nothing. On its own that only checks the server name the client *reports*. So the
relay also runs the **presence check** (`presence.*`). Voice only flows between players whose Mojang-verified UUID
is on 2b2t's main server right now, according to 2b2t.vc's public live tab list. A client modified to claim
`2b2t.org` while playing elsewhere gets silence. What's left would need the same account to actually be on 2b2t's
main server, through the queue, while being used somewhere else at the same time.

The presence check is non-invasive. It downloads the public `GET /tablist` (every 60 s) and the public join/leave
stream `GET /feed/connections`. It never sends a player name or UUID anywhere, keeps only a set of UUIDs in memory,
and stores and logs nothing per player. Tokens and coordinates are not involved: it runs entirely on the relay
(`PresenceTests.testRequestsCarryNoPlayerData`). If 2b2t.vc is down for longer than
`presence.stale_after_seconds`, the relay stops enforcing and voice keeps working (fail open). Players who are
connected but silent get `not_on_2b2t` once (typically: still in the queue).
