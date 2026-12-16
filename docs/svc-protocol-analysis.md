# simple voice chat 2.6.28: teardown and a standalone vps relay design

source jars: `voicechat-fabric-1.21.11-2.6.28.jar` (client + integrated server) and `voicechat-bukkit-2.6.28.jar` (server plugin).
method: unzipped, then disassembled with `javap -c -p` (jdk 25). every byte layout below comes from the `toBytes`/`fromBytes` bytecode. none of it is guessed.

---

## 0. tl;dr

- svc has **two planes**:
  1. **control plane**: minecraft plugin-message channels (`voicechat:*`) that ride the normal mc tcp connection. the secret handshake, player states and groups go here.
  2. **media plane**: its own **udp** socket (default `24454`) carrying opus frames, encrypted with **aes-128-gcm** under a per-player 16-byte secret.
- the client never cares *where* the udp server is. it connects to whatever `voiceHost` the `voicechat:secret` packet tells it. **so the media server can live on any vps.**
- the only thing that ties svc to the mc server is that **the secret is handed out over the mc connection**, plus the fact that the server works out proximity from **its own knowledge of player positions**.
- 2b2t never answers `voicechat:request_secret`, so a stock client just sits there disconnected.
- **the plan:** build a standalone **relay** on the vps (control websocket + udp voice server that speaks svc's wire protocol), and ship a **tiny fabric shim mod** next to the *official* svc jar. the shim reroutes the `voicechat:*` plugin channels to the vps instead of 2b2t. svc's whole audio stack (opus, rnnoise, openal, ui, groups ui) gets reused untouched.
- proximity without leaking coords: each client reports **which player uuids it can currently see** (computed locally), never x/y/z. the relay only routes a->b when **both see each other**. the stock client already drops audio from players it hasn't got loaded, so this lines up with how svc behaves anyway.

---

## 1. what's in the jars

| thing | value | where |
|---|---|---|
| mod version | 2.6.28 (mc 1.21.11) | `fabric.mod.json` |
| **compatibility version** | **`20`** (server rejects any other) | `BuildConstants.<clinit>` -> `ldc "20"`, check in `ServerVoiceEvents.onRequestSecretPacket` |
| license | **"All Rights Reserved"** | `fabric.mod.json` -> `"license"` |
| bundled natives (client) | opus, rnnoise, speex, lame/minimp3 | `natives/`, `*_LICENSE` |
| pure-java opus | concentus (bukkit jar, for server-side encode/decode via api) | `de/maxhenkel/voicechat/concentus` |
| api jar | `voicechat-api-2.6.27.jar` nested in the fabric jar | `META-INF/jars` |

server config defaults (from `ServerConfig.<init>`):

| key | default | notes |
|---|---|---|
| `port` | 24454 | `-1` = use mc port |
| `max_voice_distance` | 48.0 | sent to client as `voiceChatDistance` |
| `whisper_distance` | 24.0 | |
| `codec` | `VOIP` | enum ordinal: `VOIP=0, AUDIO=1, RESTRICTED_LOWDELAY=2` |
| `mtu_size` | 1275 | range 512-2048 |
| `keep_alive` | 1000 ms | timeout = `keep_alive * 10` both sides |
| `enable_groups` | true | |
| `voice_host` | "" | **the field we exploit** |
| `allow_recording` | true | |
| `login_timeout` | 10000 ms | |
| `broadcast_range` | -1 | `-1` -> use `max(voiceDistance, packet distance)` |

audio constants (`voice/common`): `SAMPLE_RATE=48000`, `FRAME_SIZE=960` (20 ms -> ~50 pkts/s per speaker), `MAX_OPUS_PAYLOAD_SIZE=1275`, `MAX_VOICE_CHAT_PACKET_SIZE=2048`.

---

## 2. encoding primitives (minecraft `FriendlyByteBuf`)

all big-endian.

| type | encoding |
|---|---|
| `bool` | 1 byte (0/1) |
| `byte` | 1 byte |
| `short` | 2 bytes |
| `int` | 4 bytes |
| `long` | 8 bytes |
| `float`/`double` | ieee-754, 4/8 bytes |
| `uuid` | 16 bytes: msb `long`, then lsb `long` |
| `varint` | minecraft/protobuf-style 7-bit varint |
| `byteArray` | `varint length` + bytes |
| `utf(max)` | `varint byteLength` + utf-8 bytes (max is in chars) |

---

## 3. control plane: plugin channels

these are the payloads that normally travel inside mc custom-payload packets. **the relay re-implements them over a websocket, byte for byte.**

### client -> server (c2s)

| channel | payload |
|---|---|
| `voicechat:request_secret` | `int compatibilityVersion` (=20) |
| `voicechat:update_state` | `bool disabled` |
| `voicechat:create_group` | `utf(24) name`, `bool hasPassword`, [`utf(24) password`], `short type` (0 normal, 1 open, 2 isolated) |
| `voicechat:set_group` (join) | `uuid group`, `bool hasPassword`, [`utf(512) password`] |
| `voicechat:leave_group` | *(empty)* |

### server -> client (s2c)

| channel | payload |
|---|---|
| **`voicechat:secret`** | `16B secret`, `int serverPort`, `uuid playerUUID`, `byte codec`, `int mtuSize`, `double voiceChatDistance`, `int keepAlive`, `bool groupsEnabled`, `utf voiceHost`, `bool allowRecording` |
| `voicechat:state` | `PlayerState` |
| `voicechat:states` | `int count`, `PlayerState x count` |
| `voicechat:remove_state` | `uuid` |
| `voicechat:add_group` | `ClientGroup` |
| `voicechat:remove_group` | `uuid` |
| `voicechat:joined_group` | `bool hasGroup`, [`uuid group`], `bool wrongPassword` |
| `voicechat:add_category` / `remove_category` | volume categories (plugin api; can ignore) |

structs:

```
PlayerState  = bool disabled, bool disconnected, uuid uuid, utf(32767) name, bool hasGroup, [uuid group]
ClientGroup  = uuid id, utf(512) name, bool hasPassword, bool persistent, bool hidden, short type
```

### how the client handles `voiceHost` (`InitializationData.parseAddress`)

```
voiceHost == ""             -> host = mc server ip, port = serverPort
voiceHost is an int         -> host = mc server ip, port = that int
otherwise                   -> new URI("voicechat://" + voiceHost) -> host (+ port if present)
```

so `voiceHost = "vc.yourdomain.net:24454"` sends the stock client's udp straight to your vps. no code changes needed for that part.

### client trigger (`ClientManager.onJoinWorld`)

on every world join (fabric `JOIN` event, which also fires on velocity/proxy server switches like the 2b2t queue -> main handoff) the client:
1. tears down any old voice connection,
2. sends `voicechat:request_secret(20)` via `ClientServerNetManager.sendToServer` -> `ClientPlayNetworking.send`, **with no `canSend` check**,
3. waits for `voicechat:secret` -> `ClientManager.authenticate()` -> `ClientVoicechat.connect(new InitializationData(mcServerIp, secretPacket))`.

---

## 4. media plane: udp

### datagram framing

```
client -> server:  [0xFF] [uuid playerUUID (16B)] [varint len] [ciphertext]
server -> client:  [0xFF]                         [varint len] [ciphertext]

ciphertext = IV(12B random) || AES-128-GCM(key = 16B secret, iv, tag = 128 bit)(plaintext)
plaintext  = [byte packetId] [packet body]
```

- the cipher is `AES/GCM/NoPadding`. the key is the raw 16-byte secret (`new SecretKeySpec(secret, "AES")`). the iv comes fresh from `SecureRandom` on every packet. there is no aad.
- the server reads `byteArray(2048)`, so ciphertext is capped at 2048 bytes.
- the server picks the key from the **cleartext uuid** in the header. after auth it identifies the sender by **source `SocketAddress`** (`Server.getSender` -> `address.equals`).

### packet ids (`NetworkMessage.<clinit>`)

| id | packet | dir | body |
|---|---|---|---|
| 1 | `MicPacket` | c->s | `byteArray opus`, `long seq`, `bool whispering` |
| 2 | `PlayerSoundPacket` | s->c | `uuid channelId`, `uuid sender`, `byteArray opus`, `long seq`, `float distance`, `byte flags`, [`utf(16) category`] |
| 3 | `GroupSoundPacket` | s->c | `uuid channelId`, `uuid sender`, `byteArray opus`, `long seq`, `byte flags`, [`utf(16) category`] |
| 4 | `LocationSoundPacket` | s->c | `uuid channelId`, `uuid sender`, `double x`, `double y`, `double z`, `byteArray opus`, `long seq`, `float distance`, `byte flags`, [`utf(16) category`] |
| 5 | `AuthenticatePacket` | c->s | `uuid player`, `16B secret` |
| 6 | `AuthenticateAckPacket` | s->c | *(empty)* |
| 7 | `PingPacket` | both | `uuid id`, `long timestamp` |
| 8 | `KeepAlivePacket` | both | *(empty)* |
| 9 | `ConnectionCheckPacket` | c->s | *(empty)* |
| 10 | `ConnectionCheckAckPacket` | s->c | *(empty)* |

`flags`: bit `0x01` = whispering, bit `0x02` = has category (category string follows).
for player speech the stock server sets `channelId = sender = speaker uuid`.

### session state machine (`Server$ProcessThread.run`, `ClientVoicechatConnection`)

```
client                                   server
  | -- Authenticate(uuid, secret) --->     |  (AuthThread resends until ack)
  |                                        |  secret matches? -> ClientConnection(uuid, srcAddr) in "unconnected"
  | <-------- AuthenticateAck --------     |
  | -- ConnectionCheck -------------->     |  (resent until ack)
  |                                        |  move unconnected -> connected, broadcast PlayerState(connected)
  | <------ ConnectionCheckAck -------     |
  |                                        |
  | <-------- KeepAlive (every 1s) ---     |  server drops client after keepAlive*10 with no reply
  | -- KeepAlive (echo) ------------->     |  client drops server after keepAlive*10 with no keepalive
  | -- Mic(opus, seq, whisper) ------>     |  route -> PlayerSound / GroupSound to recipients
  | <---- Ping(id, ts) / Pong --------     |
```

server packet ttl: messages older than 10 s are dropped (`Packet.getTTL`).

### stock routing (`Server.processMicPacket` / `processProximityPacket` / `processGroupPacket`)

- **in a group** (non-open) -> `GroupSoundPacket` to every member (position ignored).
- **otherwise / open group** -> `PlayerSoundPacket(distance = whisper ? 24 : 48)` to all players within `getBroadcastRange` of the speaker **in the same world**, skipping listeners in isolated groups, plus members of the speaker's open group.
- the server drops opus payloads over 1275 bytes (`packet_data_too_large`).
- permissions `voicechat.speak` / `voicechat.listen` / `voicechat.groups` (bukkit).

### client-side playback, the bit that matters most (`AudioChannel.writeToSpeaker`)

for `PlayerSoundPacket` the client:
1. looks up the sender as a player in **its own client world** (`ClientLevel.getPlayerByUUID`),
2. if that fails, searches entities in a box of ±`distance` around the camera,
3. **if the sender isn't loaded -> `return` (audio silently dropped)**,
4. otherwise plays it as positional openal audio at the entity, with attenuation computed **locally** from `distance`.

so the stock client already does "can i see you" filtering and distance falloff by itself. the relay doesn't need anyone's coordinates to give correct-sounding proximity chat. it only has to decide who's *allowed* to receive a stream.

`GroupSoundPacket` plays non-positional (static), anywhere on the map.

---

## 5. why it won't work on 2b2t as-is

1. 2b2t doesn't register or answer `voicechat:*`, so no secret, so no udp connection.
2. even if someone handed you a secret, the stock server's proximity uses **server-side positions**, and an external vps has none.
3. the stock client still fires `voicechat:request_secret` at 2b2t on every join, which tells them you run svc. harmless on its own, but it's a fingerprint.

---

## 6. options

| | approach | what users install | proximity data | verdict |
|---|---|---|---|---|
| **A** | **vps relay + shim mod** next to official svc | official svc + your shim | uuid-visibility list (no coords) | **recommended** |
| B | fork svc client with relay support baked in | your fork | anything you want | **blocked by "All Rights Reserved"**: fine for private personal use, not for handing out to "anyone" |
| C | proxy-side injection (e.g. a zenithproxy plugin or your own local mitm proxy) answering `request_secret` | official svc only, but must play through the proxy | proxy tracks entities | neat "zero client mods" path for people already on zenith. niche, more moving parts |
| D | write your own voice mod from scratch | your mod | anything | most work, throws away svc's mature audio/ui stack |

---

## 7. recommended architecture (option A)

```
             ┌──────────────── player's pc ────────────────┐
             │  minecraft 1.21.11 + fabric                  │
             │  ├─ official svc 2.6.x (audio, ui, udp)      │
             │  └─ your shim mod                            │
             │      • intercepts voicechat:* c2s            │
             │      • injects voicechat:* s2c               │
             │      • reports visible player uuids          │
             └───────┬───────────────────────┬──────────────┘
         mc tcp      │                       │ wss (control)    udp 24454 (svc media,
     (2b2t sees      │                       │                   stock svc client talks
      nothing vc)    ▼                       ▼                   to it directly)
                 2b2t.org          ┌──────────── vps ────────────────┐
                                   │ relay                            │
                                   │  • auth (mojang session proof)   │
                                   │  • control: svc plugin payloads  │
                                   │  • groups / states per mc server │
                                   │  • udp svc server (aes-gcm)      │
                                   │  • visibility-graph router       │
                                   └──────────────────────────────────┘
```

### 7.1 identity: prove uuid ownership without touching tokens

the same trick online-mode servers use:

1. shim opens `wss://vc.yourdomain.net/v1/control`.
2. relay sends `challenge { nonce }`.
3. shim calls `MinecraftSessionService.joinServer(profile, accessToken, serverId = mcSha1Hex(nonce))`, the exact call the client makes when joining any online-mode server. **the access token goes to mojang only and never touches your vps.**
4. shim sends `verify { username }`.
5. relay calls `GET https://sessionserver.mojang.com/session/minecraft/hasJoined?username=<name>&serverId=<hash>` and gets back the real uuid + name. authed.
6. relay issues a short-lived session token (cache ~1 h) so world switches (queue -> main) don't spam mojang.

without this, anyone could claim any uuid and listen in. it's not optional.

### 7.2 control tunnel

websocket binary frames: `[utf channelId][payload bytes]`, where the payload is **exactly** the svc plugin-channel bytes from §3. extension channels:

| channel | dir | payload |
|---|---|---|
| `relay:hello` | c->s | `utf mcServerHost` (e.g. `2b2t.org`) -> scopes groups/states/routing per mc server |
| `relay:visible` | c->s | `varint n`, then `n x (uuid, float distance)`. sent ~4x/s, built from `client.world.getPlayers()` |
| `relay:bye` | c->s | left the mc server |

when the relay receives `voicechat:request_secret(20)` it generates a 16-byte secret for that uuid and replies `voicechat:secret` with:

```
serverPort = 24454, codec = 0 (VOIP), mtu = 1275, distance = 48.0, keepAlive = 1000,
groupsEnabled = true, voiceHost = "vc.yourdomain.net:24454", allowRecording = <your call>
```

the stock svc client then connects over udp to the relay all by itself.

### 7.3 shim mod: hook points

| hook | how | why |
|---|---|---|
| outgoing svc packets | mixin `@Inject(HEAD, cancellable)` on `de.maxhenkel.voicechat.net.ClientServerNetManager.sendToServer(Packet)` (static) | if relay mode is on for the current server, serialize via the packet's own `toBytes` -> send over wss, **cancel** so nothing reaches 2b2t. queue `request_secret` until auth finishes |
| incoming svc packets | on wss frame, decode with the svc packet class's `fromBytes`, then on the mc thread call `ClientServerChannel.onClientPacket(player, packet)` for the right channel (fields on `NetManager`, reached via `CommonCompatibilityManager.INSTANCE.getNetManager()`) | lets svc's own handlers (`ClientManager.authenticate`, state/group managers) run as if the mc server had sent it |
| visibility reporter | client tick, every 5 ticks | sends `relay:visible` |
| activation | config allowlist of server hosts (`2b2t.org`, `*.2b2t.org`, ...) | never hijack servers that run real svc |

this touches svc's internal class names, so **pin svc to 2.6.x / compat 20** and re-check on updates. (a version-agnostic alternative is hooking mc's `ClientConnection.send` for `voicechat:*` custom payloads and injecting s2c payloads through fabric's payload codecs. more robust, more fiddly.)

### 7.4 proximity routing without coordinates: the mutual-visibility graph

route mic from **a** to **b** as a `PlayerSoundPacket(distance = 48, or 24 if whispering)` iff all of these hold:

- a and b are in the same `mcServerHost` scope,
- b's latest `relay:visible` (<= 2 s old) contains a with reported distance <= 48 (<= 24 for whisper),
- **and** a's latest `relay:visible` contains b (mutual),
- b is connected, not `disabled`, not in an isolated group (same rules as stock),
- a has no non-open group (otherwise it goes to the group path instead).

groups: same as stock. `GroupSoundPacket` to members, works map-wide **and in the 2b2t queue**, so your crew can talk while sitting in queue.

why mutual: a modded client can lie and say "i can see everyone". with mutual, the victim's own client has to see the liar too, which means the liar is physically loaded next to them anyway. lying the other way ("i can't see you") only mutes yourself.

what the relay learns: **who is near whom and who's in which group. never where.** the operator (you) still gets social-graph metadata, so tell users that.

### 7.5 player states

send `voicechat:state(s)` only for players that are mutually visible or in your group. that keeps the client ui working (talk icons, group hud) without letting anyone list every 2b2t player who's on vc.

---

## 8. security and abuse

- **ddos**: everyone gets your udp ip inside `voiceHost`. 2b2t + public ip = target. a do droplet gets null-routed under load. options: host udp on a ddos-filtered provider (game-focused hosts with udp mitigation), keep the wss control plane behind a cdn proxy so the tcp origin stays hidden, be ready to rotate ip (`voiceHost` is just config).
- **no reflection/amplification**: only answer udp from authenticated uuids with a valid gcm tag. never send a reply bigger than the request to an unauthenticated source. (stock svc has a debug `PingHandler` for unknown uuids. leave it out.)
- **rate limits**: <= ~60 mic pkts/s per connection, opus <= 1275 B, websocket message caps, a per-ip limit on challenge/verify.
- **secret lifecycle**: a new secret per `request_secret`. drop the old connection when a uuid re-auths from a new address.
- **don't fingerprint yourself**: the shim must cancel the `voicechat:*` c2s payloads to 2b2t. (fabric still advertises registered channel names on join. that's out of svc's hands, and 2b2t sees your mod list that way regardless.)
- **recording**: `allowRecording` makes the svc client able to record what it hears. decide your policy and set it in `voicechat:secret`.

---

## 9. capacity (rough, $6-12 droplet)

one s->c voice packet ~ 28 (ip/udp) + 1 + 2 + 12 (iv) + 16 (tag) + ~45 (ids, uuids, seq, distance) + ~60-100 (opus voip frame, estimate) ~ **165-205 B**, x 50/s ~ **65-80 kbps per (talker, listener) pair**.

- 50 users online, ~5 talking at once, ~6 listeners each -> 30 streams -> **~2.4 Mbps** egress while they talk.
- 1 vcpu does aes-gcm on a few thousand pkts/s without breaking a sweat. bandwidth (1-2 tb/mo on do) and ddos are the real limits, not cpu.

---

## 10. legal and upkeep

- svc is **All Rights Reserved**. don't redistribute a modified svc jar, and don't paste their code into your relay. write the relay fresh from this protocol spec (interoperability), and make the shim its own mod that *depends on* the official svc download. not legal advice. worth messaging the author if you plan to go big.
- svc bumps `COMPATIBILITY_VERSION` on protocol changes. the relay must match (currently **20**), so gate it and log mismatches.

---

## 11. build plan

1. **codec lib** (java 21, shared by relay + shim): friendlybytebuf primitives, aes-gcm framing, all 10 udp packets + plugin payloads. **validate against the real thing**: run a local paper server with `voicechat-bukkit-2.6.28.jar`, connect a stock client, log the secret, capture udp, and assert your decoder reproduces every packet.
2. **relay v0**: wss control (secret + states + groups) + udp server (auth -> check -> keepalive -> mic -> group routing). test with stock svc + a dev shim on a plain fabric server that has no svc.
3. **shim mod**: mixins from §7.3, mojang session auth, server allowlist, config screen.
4. **visibility routing** (§7.4) + state filtering (§7.5).
5. **hardening + deploy**: systemd service, caddy/tls for wss, firewall `443/tcp` + `24454/udp`, rate limits, metrics.
6. **live test** on 2b2t: queue -> main handoff, dimension changes (nether/end reload the world -> `JOIN` re-fires), elytra speed (visibility churn), reconnects.

---

## appendix: class map (for re-checking on svc updates)

| concern | class |
|---|---|
| plugin payload codecs | `de.maxhenkel.voicechat.net.*Packet` |
| udp framing (server) | `voice.common.NetworkMessage.readPacketServer / writeServer / write` |
| udp framing (client) | `voice.client.ClientNetworkMessage.readPacketClient / writeClient` |
| crypto | `voice.common.Secret` (`AES/GCM/NoPadding`, iv 12, tag 128) |
| server loop + state machine | `voice.server.Server$ProcessThread.run` |
| routing | `voice.server.Server.processMicPacket / processProximityPacket / processGroupPacket / broadcast` |
| compat check | `voice.server.ServerVoiceEvents.onRequestSecretPacket` |
| client join -> request | `voice.client.ClientManager.onJoinWorld` |
| client secret -> connect | `voice.client.ClientManager.authenticate` -> `InitializationData.parseAddress` |
| client udp loop | `voice.client.ClientVoicechatConnection.run` |
| client playback / entity lookup | `voice.client.AudioChannel.writeToSpeaker` |
| outgoing svc payload choke point | `net.ClientServerNetManager.sendToServer` (static) |
