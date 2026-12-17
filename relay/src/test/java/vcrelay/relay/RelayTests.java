package vcrelay.relay;

import vcrelay.codec.AudioCodec;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.GroupType;
import vcrelay.codec.PlayerState;
import vcrelay.codec.Secret;
import vcrelay.codec.SvcConstants;
import vcrelay.codec.VoiceFrame;
import vcrelay.codec.VoicePacket;
import vcrelay.testkit.Check;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;

public final class RelayTests {
    private static final byte[] OPUS = {0x48, 0x65, 0x79};

    static {
        Log.setup(false);
        Logger.getLogger("").setLevel(Level.WARNING);
    }

    private RelayTests() {
    }

    private static RelayServer start(String... overrides) throws IOException {
        Properties p = new Properties();
        p.setProperty("control.bind", "127.0.0.1");
        p.setProperty("control.port", "0");
        p.setProperty("control.trust_proxy", "false");
        p.setProperty("voice.bind", "127.0.0.1");
        p.setProperty("voice.port", "0");
        p.setProperty("auth.mode", "insecure_offline");
        p.setProperty("limits.sessions_per_ip", "100");
        p.setProperty("groups.enabled", "true");
        for (int i = 0; i < overrides.length; i += 2) {
            p.setProperty(overrides[i], overrides[i + 1]);
        }
        return RelayServer.start(RelayConfig.fromProperties(p), null);
    }

    private static FakeClient login(RelayServer relay, String name) throws Exception {
        return FakeClient.login(relay.controlPort(), relay.config().controlPath, name, "2b2t.org");
    }

    private static FakeClient onVoice(RelayServer relay, String name) throws Exception {
        FakeClient client = login(relay, name);
        client.connectVoice();
        return client;
    }

    private static void settle() throws InterruptedException {
        Thread.sleep(150);
    }

    public static void testHandshakeMatchesStockSecretPacket() throws Exception {
        try (RelayServer relay = start("voice.keep_alive_ms", "1000");
             FakeClient alice = login(relay, "alice")) {
            Check.equal(OfflineAuthenticator.offlineUuid("alice"), alice.uuid, "offline uuid");
            ControlPayload.SecretInfo info = alice.connectVoice();
            Check.equal(alice.uuid, info.player(), "secret is for alice");
            Check.equal(AudioCodec.VOIP, info.codec(), "codec");
            Check.equal(SvcConstants.MAX_OPUS_PAYLOAD, info.mtuSize(), "mtu");
            Check.equal(48.0, info.voiceDistance(), "distance");
            Check.equal(1000, info.keepAlive(), "keep alive");
            Check.equal(true, info.groupsEnabled(), "groups");
            Check.equal(false, info.allowRecording(), "recording off by default");
            Check.equal("127.0.0.1:" + relay.voicePort(), info.voiceHost(), "voice host");
            Check.equal(relay.voicePort(), info.serverPort(), "server port");
            PlayerState self = alice.expectState(alice.uuid, s -> !s.disconnected());
            Check.equal("alice", self.name(), "own state flips to connected after the UDP handshake");
        }
    }

    public static void testIncompatibleSvcVersionIsRefused() throws Exception {
        try (RelayServer relay = start(); FakeClient alice = login(relay, "alice")) {
            alice.send(new ControlPayload.RequestSecret(19));
            ControlPayload.RelayError error = alice.expect(ControlPayload.RelayError.class);
            Check.equal("incompatible_version", error.code(), "error code");
        }
    }

    public static void testResumeTokenSkipsChallenge() throws Exception {
        try (RelayServer relay = start()) {
            FakeClient first = login(relay, "alice");
            String token = first.resumeToken;
            first.close();
            try (FakeClient again = FakeClient.open(relay.controlPort(), relay.config().controlPath, "alice")) {
                again.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "fake/1", "2b2t.org", token));
                ControlPayload next = again.control.poll(FakeClient.TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS);
                Check.isTrue(next instanceof ControlPayload.AuthOk, "auth_ok straight away, got " + next);
                Check.equal(first.uuid, ((ControlPayload.AuthOk) next).player(), "same player");
            }
        }
    }

    public static void testSecondLoginReplacesFirst() throws Exception {
        try (RelayServer relay = start(); FakeClient first = login(relay, "alice"); FakeClient second = login(relay, "alice")) {
            ControlPayload.RelayError error = first.expect(ControlPayload.RelayError.class);
            Check.equal("replaced", error.code(), "old session told why");
            second.connectVoice();
        }
    }

    public static void testServerAllowListAndNormalization() throws Exception {
        try (RelayServer relay = start("servers.allowed", "2b2t.org")) {
            try (FakeClient ok = FakeClient.login(relay.controlPort(), relay.config().controlPath, "alice", "2B2T.org:25565")) {
                Check.isTrue(ok.uuid != null, "case and port are normalized away");
            }
            try (FakeClient nope = FakeClient.open(relay.controlPort(), relay.config().controlPath, "bob")) {
                nope.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "fake/1", "constantiam.net", null));
                Check.equal("server_not_allowed", nope.expect(ControlPayload.RelayError.class).code(), "error code");
            }
        }
    }

    public static void testProximityNeedsMutualVisibility() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob");
             FakeClient carol = onVoice(relay, "carol")) {
            alice.sees(bob.uuid, 10, carol.uuid, 10);
            bob.sees(alice.uuid, 10);
            carol.sees(); // carol does NOT have alice loaded
            settle();

            alice.mic(OPUS, 1, false);
            VoicePacket.PlayerSound heard = bob.expectVoice(VoicePacket.PlayerSound.class);
            Check.equal(alice.uuid, heard.sender(), "sender");
            Check.equal(alice.uuid, heard.channelId(), "channel id = sender, like stock");
            Check.bytes(OPUS, heard.opus(), "opus passed through untouched");
            Check.equal(1L, heard.sequence(), "sequence passed through");
            Check.equal(48f, heard.distance(), "distance = voice distance");
            Check.equal(false, heard.whispering(), "not whispering");
            carol.expectSilence(300);
            alice.expectSilence(100);
        }
    }

    public static void testOneSidedClaimDoesNotLetYouEavesdrop() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient mallory = onVoice(relay, "mallory")) {
            mallory.sees(alice.uuid, 1); // lies: "alice is right next to me"
            alice.sees();                // alice's client has no mallory loaded
            settle();
            alice.mic(OPUS, 1, false);
            mallory.expectSilence(300);
        }
    }

    public static void testE2eKeyTrafficOnlyPassesBetweenPlayersWhoSeeEachOther() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob");
             FakeClient mallory = onVoice(relay, "mallory")) {
            alice.sees(bob.uuid, 10);
            bob.sees(alice.uuid, 10);
            mallory.sees(alice.uuid, 1, bob.uuid, 1); // one-sided: nobody has mallory loaded
            settle();
            byte[] blob = {1, 1, 42, 7};
            alice.send(new ControlPayload.E2e(List.of(new ControlPayload.E2eEntry(bob.uuid, blob))));
            ControlPayload.E2e got = bob.expect(ControlPayload.E2e.class);
            Check.equal(alice.uuid, got.entries().get(0).peer(), "the relay names the real sender");
            Check.bytes(blob, got.entries().get(0).blob(), "and passes the bytes through untouched");
            mallory.send(new ControlPayload.E2e(List.of(new ControlPayload.E2eEntry(alice.uuid, blob),
                    new ControlPayload.E2eEntry(bob.uuid, blob))));
            alice.send(new ControlPayload.E2e(List.of(new ControlPayload.E2eEntry(mallory.uuid, blob))));
            alice.expectNo(ControlPayload.E2e.class, 300);
            bob.expectNo(ControlPayload.E2e.class, 1);
            mallory.expectNo(ControlPayload.E2e.class, 1);
        }
    }

    public static void testE2eKeyTrafficIsBudgeted() throws Exception {
        try (RelayServer relay = start("limits.e2e_entries_per_second", "5");
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob")) {
            alice.sees(bob.uuid, 10);
            bob.sees(alice.uuid, 10);
            settle();
            List<ControlPayload.E2eEntry> batch = new java.util.ArrayList<>();
            for (int i = 0; i < ControlPayload.E2E_MAX_ENTRIES; i++) {
                batch.add(new ControlPayload.E2eEntry(bob.uuid, new byte[]{1, 1, (byte) i}));
            }
            alice.send(new ControlPayload.E2e(batch));
            settle();
            int delivered = 0;
            while (bob.control.poll() instanceof ControlPayload payload) {
                if (payload instanceof ControlPayload.E2e) {
                    delivered++;
                }
            }
            Check.equal(20, delivered, "a burst of 4 s worth (5/s), the rest dropped");
            alice.sees(bob.uuid, 10); // and alice is still connected
            alice.expectNo(ControlPayload.RelayError.class, 200);
        }
    }

    public static void testGroupsAreOffUnlessTurnedOn() {
        Check.equal(false, RelayConfig.fromProperties(new Properties()).groupsEnabled, "code default: proximity only");
    }

    public static void testDistanceAndWhisperRanges() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob")) {
            alice.sees(bob.uuid, 30);
            bob.sees(alice.uuid, 30);
            settle();
            alice.mic(OPUS, 1, true);
            bob.expectSilence(250); // whisper range 24 < 30
            alice.mic(OPUS, 2, false);
            Check.equal(2L, bob.expectVoice(VoicePacket.PlayerSound.class).sequence(), "normal voice carries 48");

            bob.sees(alice.uuid, 10);
            settle();
            alice.mic(OPUS, 3, true);
            bob.expectSilence(250);

            alice.sees(bob.uuid, 10); // now both agree
            settle();
            alice.mic(OPUS, 5, true);
            VoicePacket.PlayerSound whisper = bob.expectVoice(VoicePacket.PlayerSound.class);
            Check.equal(true, whisper.whispering(), "whisper flag");
            Check.equal(24f, whisper.distance(), "whisper distance");

            bob.sees(alice.uuid, 60);
            settle();
            alice.mic(OPUS, 6, false);
            bob.expectSilence(250); // out of 48
        }
    }

    public static void testStaleVisibilityStopsAudio() throws Exception {
        try (RelayServer relay = start("visibility.max_age_ms", "400");
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob")) {
            alice.sees(bob.uuid, 5);
            bob.sees(alice.uuid, 5);
            settle();
            alice.mic(OPUS, 1, false);
            bob.expectVoice(VoicePacket.PlayerSound.class);
            Thread.sleep(600);
            alice.mic(OPUS, 2, false);
            bob.expectSilence(250);
        }
    }

    public static void testOversizedOpusIsDropped() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob")) {
            alice.sees(bob.uuid, 5);
            bob.sees(alice.uuid, 5);
            settle();
            alice.mic(new byte[SvcConstants.MAX_OPUS_PAYLOAD + 1], 1, false);
            bob.expectSilence(250);
            alice.mic(new byte[SvcConstants.MAX_OPUS_PAYLOAD], 2, false);
            Check.equal(2L, bob.expectVoice(VoicePacket.PlayerSound.class).sequence(), "max-size frame passes");
        }
    }

    public static void testGroupsWorkAnywhereWithPasswords() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob");
             FakeClient carol = onVoice(relay, "carol")) {
            bob.send(new ControlPayload.CreateGroup("queue gang", "pw", GroupType.NORMAL));
            ControlPayload.AddGroup added = bob.expect(ControlPayload.AddGroup.class);
            Check.equal("queue gang", added.group().name(), "group name");
            Check.equal(true, added.group().hasPassword(), "has password");
            UUID groupId = added.group().id();
            Check.equal(groupId, bob.expect(ControlPayload.JoinedGroup.class).group(), "creator joins");
            Check.equal(groupId, alice.expect(ControlPayload.AddGroup.class).group().id(), "everyone on the server sees the group");

            alice.send(new ControlPayload.JoinGroup(groupId, "wrong"));
            ControlPayload.JoinedGroup denied = alice.expect(ControlPayload.JoinedGroup.class);
            Check.equal(null, denied.group(), "not joined");
            Check.equal(true, denied.wrongPassword(), "wrong password flagged");

            alice.send(new ControlPayload.JoinGroup(groupId, "pw"));
            Check.equal(groupId, alice.expect(ControlPayload.JoinedGroup.class).group(), "joined");

            alice.mic(OPUS, 7, false);
            VoicePacket.GroupSound heard = bob.expectVoice(VoicePacket.GroupSound.class);
            Check.equal(alice.uuid, heard.sender(), "group sender");
            Check.equal(7L, heard.sequence(), "group sequence");
            carol.expectSilence(250);

            PlayerState bobAsSeenByAlice = alice.expectState(bob.uuid, s -> groupId.equals(s.group()));
            Check.equal(groupId, bobAsSeenByAlice.group(), "member sees group id");

            alice.send(new ControlPayload.LeaveGroup());
            Check.equal(null, alice.expect(ControlPayload.JoinedGroup.class).group(), "left");
            bob.send(new ControlPayload.LeaveGroup());
            Check.equal(groupId, carol.expect(ControlPayload.RemoveGroup.class).group(), "empty group is removed");
        }
    }

    public static void testNormalGroupSilencesProximityButOpenGroupDoesNot() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob");
             FakeClient carol = onVoice(relay, "carol")) {
            alice.sees(carol.uuid, 5);
            carol.sees(alice.uuid, 5);
            settle();

            alice.send(new ControlPayload.CreateGroup("closed", null, GroupType.NORMAL));
            UUID closed = alice.expect(ControlPayload.JoinedGroup.class).group();
            bob.send(new ControlPayload.JoinGroup(closed, null));
            bob.expect(ControlPayload.JoinedGroup.class);
            alice.mic(OPUS, 1, false);
            bob.expectVoice(VoicePacket.GroupSound.class);
            carol.expectSilence(250);

            alice.send(new ControlPayload.CreateGroup("open", null, GroupType.OPEN));
            UUID open = alice.expect(ControlPayload.JoinedGroup.class).group();
            Check.isTrue(!open.equals(closed), "new group");
            bob.send(new ControlPayload.JoinGroup(open, null));
            bob.expect(ControlPayload.JoinedGroup.class);
            settle();
            alice.mic(OPUS, 2, false);
            Check.equal(2L, bob.expectVoice(VoicePacket.GroupSound.class).sequence(), "open group member gets group audio");
            Check.equal(2L, carol.expectVoice(VoicePacket.PlayerSound.class).sequence(), "nearby outsider still hears proximity");
        }
    }

    public static void testIsolatedGroupMembersDoNotHearProximity() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient carol = onVoice(relay, "carol")) {
            carol.send(new ControlPayload.CreateGroup("bunker", null, GroupType.ISOLATED));
            carol.expect(ControlPayload.JoinedGroup.class);
            alice.sees(carol.uuid, 5);
            carol.sees(alice.uuid, 5);
            settle();
            alice.mic(OPUS, 1, false);
            carol.expectSilence(300);
        }
    }

    public static void testProximityOnlyRelayRefusesGroups() throws Exception {
        try (RelayServer relay = start("groups.enabled", "false");
             FakeClient alice = login(relay, "alice");
             FakeClient bob = onVoice(relay, "bob")) {
            ControlPayload.SecretInfo info = alice.connectVoice();
            Check.equal(false, info.groupsEnabled(), "SVC is told groups are off, so it disables its group UI");
            alice.send(new ControlPayload.CreateGroup("call", null, GroupType.NORMAL));
            Check.equal("groups_disabled", alice.expect(ControlPayload.RelayError.class).code(), "no groups can be created");
            alice.send(new ControlPayload.JoinGroup(UUID.randomUUID(), null));

            alice.sees(bob.uuid, 10);
            bob.sees(alice.uuid, 10);
            settle();
            alice.mic(OPUS, 1, false);
            Check.equal(1L, bob.expectVoice(VoicePacket.PlayerSound.class).sequence(), "proximity still works");
            bob.sees(alice.uuid, 200);
            settle();
            alice.mic(OPUS, 2, false);
            bob.expectSilence(250);
        }
    }

    public static void testInvalidGroupNameRejected() throws Exception {
        try (RelayServer relay = start(); FakeClient alice = onVoice(relay, "alice")) {
            alice.send(new ControlPayload.CreateGroup(" leading space", null, GroupType.NORMAL));
            Check.equal("invalid_group", alice.expect(ControlPayload.RelayError.class).code(), "stock GROUP_REGEX enforced");
        }
    }

    public static void testStatesOnlyForMutuallyVisiblePlayers() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice")) {
            FakeClient bob = onVoice(relay, "bob");
            alice.sees(bob.uuid, 20);
            bob.sees(alice.uuid, 20);
            PlayerState bobState = alice.expectState(bob.uuid, s -> true);
            Check.equal("bob", bobState.name(), "state appears once mutually visible");
            Check.equal(null, bobState.group(), "no group leaked");

            bob.close();
            ControlPayload.RemoveState removed = alice.expect(ControlPayload.RemoveState.class);
            Check.equal(bob.uuid, removed.player(), "state removed when bob leaves");
        }
    }

    public static void testKeepAliveTimeoutMarksDisconnected() throws Exception {
        try (RelayServer relay = start("voice.keep_alive_ms", "100");
             FakeClient alice = onVoice(relay, "alice")) {
            alice.expectState(alice.uuid, s -> !s.disconnected()); // skip the initial "disconnected" snapshot
            alice.expectVoice(VoicePacket.KeepAlive.class);
            alice.echoKeepAlives = false;
            PlayerState state = alice.expectState(alice.uuid, PlayerState::disconnected);
            Check.equal(true, state.disconnected(), "timed out after 10 missed keep-alives");
        }
    }

    public static void testVoiceHandshakeToleratesRealClientRetries() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = login(relay, "bob")) {
            bob.prepareVoice();
            bob.sendVoice(new VoicePacket.ConnectionCheck()); // before authenticating: must be ignored
            Check.equal(List.of(), bob.collectVoice(250), "no reply to a connection check before authenticate");
            bob.sendVoice(new VoicePacket.Authenticate(bob.uuid, bob.secret()));
            bob.sendVoice(new VoicePacket.Authenticate(bob.uuid, bob.secret())); // first ack "lost"
            bob.expectVoice(VoicePacket.AuthenticateAck.class);
            bob.expectVoice(VoicePacket.AuthenticateAck.class);
            bob.sendVoice(new VoicePacket.ConnectionCheck());
            bob.sendVoice(new VoicePacket.ConnectionCheck());
            bob.expectVoice(VoicePacket.ConnectionCheckAck.class);
            bob.expectVoice(VoicePacket.ConnectionCheckAck.class);
            bob.sendVoice(new VoicePacket.Ping(UUID.randomUUID(), System.currentTimeMillis())); // a pong: ignored

            alice.sees(bob.uuid, 5);
            bob.sees(alice.uuid, 5);
            settle();
            bob.mic(OPUS, 1, false);
            Check.equal(1L, alice.expectVoice(VoicePacket.PlayerSound.class).sequence(), "connected after the retries");
        }
    }

    public static void testUnauthenticatedDatagramsGetNoReply() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             DatagramSocket attacker = new DatagramSocket()) {
            attacker.setSoTimeout(400);
            InetSocketAddress target = new InetSocketAddress("127.0.0.1", relay.voicePort());
            Secret guessed = Secret.random();
            byte[][] probes = {
                    VoiceFrame.encodeServerBound(alice.uuid, guessed, new VoicePacket.Authenticate(alice.uuid, guessed)),
                    VoiceFrame.encodeServerBound(UUID.randomUUID(), guessed, new VoicePacket.Ping(UUID.randomUUID(), 1)),
                    new byte[]{(byte) 0xFF, 1, 2, 3},
                    new byte[]{0x00},
            };
            for (byte[] probe : probes) {
                attacker.send(new DatagramPacket(probe, probe.length, target));
            }
            try {
                attacker.receive(new DatagramPacket(new byte[2048], 2048));
                throw new AssertionError("relay answered an unauthenticated datagram");
            } catch (SocketTimeoutException expected) {
                // silence is correct
            }
        }
    }

    public static void testWebSocketEndpointHygiene() throws Exception {
        try (RelayServer relay = start()) {
            Check.isTrue(rawHttp(relay.controlPort(), "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").startsWith("HTTP/1.1 200"), "healthz");
            Check.isTrue(rawHttp(relay.controlPort(), "GET /v1/control HTTP/1.1\r\nHost: x\r\n\r\n").startsWith("HTTP/1.1 400"), "no upgrade -> 400");
            Check.isTrue(rawHttp(relay.controlPort(), "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n").startsWith("HTTP/1.1 404"), "unknown path -> 404");

            try (Socket socket = new Socket("127.0.0.1", relay.controlPort())) {
                socket.setSoTimeout(3000);
                OutputStream out = socket.getOutputStream();
                out.write(("GET /v1/control HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String head = readHead(socket.getInputStream());
                Check.isTrue(head.startsWith("HTTP/1.1 101"), "upgrade accepted");
                Check.isTrue(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "RFC 6455 sample accept key");
                out.write(new byte[]{(byte) 0x82, 0x01, 0x00}); // unmasked client frame: protocol error
                out.flush();
                InputStream in = socket.getInputStream();
                int b0 = in.read();
                Check.equal(0x88, b0, "server answers with a close frame");
                in.read();
                int code = (in.read() << 8) | in.read();
                Check.equal(1002, code, "close code 1002");
            }
        }
    }

    private static String rawHttp(int port, String request) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(3000);
            socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            return readHead(socket.getInputStream());
        }
    }

    private static String readHead(InputStream in) throws IOException {
        StringBuilder head = new StringBuilder();
        while (!head.toString().endsWith("\r\n\r\n")) {
            int b = in.read();
            if (b < 0) {
                break;
            }
            head.append((char) b);
        }
        return head.toString();
    }

    private static final UUID NOTCH = UUID.fromString("069a79f4-44e9-4726-a5be-fca90e38aaf5");

    public static void testMojangAuthAgainstFakeSessionServer() throws Exception {
        try (FakeSessionServer mojang = new FakeSessionServer(Map.of("Notch", NOTCH));
             RelayServer relay = start("auth.mode", "mojang", "auth.mojang_url", mojang.url())) {
            Check.equal("127.0.0.1", relay.authHost(), "auth host defaults to the host of voice.public_host");
            try (FakeClient notch = FakeClient.open(relay.controlPort(), relay.config().controlPath, "Notch")) {
                notch.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "fake/1", "2b2t.org", null));
                ControlPayload.Challenge challenge = notch.expect(ControlPayload.Challenge.class);
                Check.equal("127.0.0.1", challenge.relayHost(), "relay names itself");
                Check.isTrue(challenge.nonce().matches("[0-9a-f]{40}"), "160-bit random nonce");
                mojang.join("Notch", vcrelay.codec.MojangHash.relayServerId("127.0.0.1", challenge.nonce()));
                notch.send(new ControlPayload.Verify("Notch"));
                Check.equal(NOTCH, notch.expect(ControlPayload.AuthOk.class).player(), "uuid from the session server");
            }
            try (FakeClient liar = FakeClient.open(relay.controlPort(), relay.config().controlPath, "Herobrine")) {
                liar.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "fake/1", "2b2t.org", null));
                liar.expect(ControlPayload.Challenge.class);
                liar.send(new ControlPayload.Verify("Herobrine"));
                Check.equal("auth_failed", liar.expect(ControlPayload.RelayError.class).code(), "no joinServer, no entry");
            }
        }
    }

    public static void testRelayedChallengeCannotImpersonateYou() throws Exception {
        try (FakeSessionServer mojang = new FakeSessionServer(Map.of("Notch", NOTCH));
             RelayServer relay = start("auth.mode", "mojang", "auth.mojang_url", mojang.url());
             FakeClient attacker = FakeClient.open(relay.controlPort(), relay.config().controlPath, "Notch")) {
            attacker.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "evil/1", "2b2t.org", null));
            String stolenNonce = attacker.expect(ControlPayload.Challenge.class).nonce();
            mojang.join("Notch", vcrelay.codec.MojangHash.relayServerId("evil.example", stolenNonce));
            attacker.send(new ControlPayload.Verify("Notch"));
            Check.equal("auth_failed", attacker.expect(ControlPayload.RelayError.class).code(),
                    "a challenge answered for another relay is worthless here");
            Check.isTrue(mojang.queries.size() == 1 && !mojang.queries.get(0).endsWith(stolenNonce),
                    "the relay never asks Mojang about a raw nonce: " + mojang.queries);
        }
        try (FakeSessionServer mojang = new FakeSessionServer(Map.of("Notch", NOTCH));
             RelayServer relay = start("auth.mode", "mojang", "auth.mojang_url", mojang.url());
             FakeClient attacker = FakeClient.open(relay.controlPort(), relay.config().controlPath, "Notch")) {
            attacker.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "evil/1", "2b2t.org", null));
            ControlPayload.Challenge forwarded = attacker.expect(ControlPayload.Challenge.class);
            mojang.join("Notch", vcrelay.codec.MojangHash.relayServerId(forwarded.relayHost(), forwarded.nonce()));
            attacker.send(new ControlPayload.Verify("Notch"));
            Check.equal(NOTCH, attacker.expect(ControlPayload.AuthOk.class).player(),
                    "control: without host binding on the client side, the relayed challenge works");
        }
    }

    public static void testExplicitAuthHostWins() throws Exception {
        try (RelayServer relay = start("auth.relay_host", "VC.EXAMPLE.com:443")) {
            Check.equal("vc.example.com", relay.authHost(), "normalized, port stripped");
        }
    }

    public static void testUnauthenticatedConnectionsTimeOut() throws Exception {
        try (RelayServer relay = start("auth.handshake_timeout_seconds", "1")) {
            try (FakeClient silent = FakeClient.open(relay.controlPort(), relay.config().controlPath, "nobody")) {
                Check.equal("auth_timeout", silent.expect(ControlPayload.RelayError.class).code(), "never said hello");
            }
            try (FakeClient staller = FakeClient.open(relay.controlPort(), relay.config().controlPath, "staller")) {
                staller.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "fake/1", "2b2t.org", null));
                staller.expect(ControlPayload.Challenge.class);
                Check.equal("auth_timeout", staller.expect(ControlPayload.RelayError.class).code(), "never verified");
            }
            try (FakeClient fine = login(relay, "alice")) {
                Thread.sleep(1500);
                fine.connectVoice();
            }
        }
    }

    public static void testMojangCallsAreCappedRelayWide() throws Exception {
        try (FakeSessionServer mojang = new FakeSessionServer(Map.of("Notch", NOTCH))) {
            MojangAuthenticator auth = new MojangAuthenticator(mojang.url(), 0.001, 2, 8);
            mojang.join("Notch", "abc");
            Check.equal(NOTCH, auth.verify("Notch", "abc").uuid(), "first call");
            Check.equal(NOTCH, auth.verify("Notch", "abc").uuid(), "second call (burst)");
            Authenticator.AuthException busy = Check.throwsA(Authenticator.AuthException.class,
                    () -> auth.verify("Notch", "abc"), "third call over the cap");
            Check.isTrue(busy.getMessage().contains("busy"), "says busy: " + busy.getMessage());
            Check.equal(2, mojang.queries.size(), "the capped call never reached Mojang");
        }
    }

    public static void testSessionServerResponseParsing() throws Exception {
        Authenticator.Profile profile = MojangAuthenticator.parseProfile(
                "{\"properties\":[{\"name\":\"textures\",\"value\":\"x\",\"signature\":\"y\"}],"
                        + "\"id\":\"069a79f444e94726a5befca90e38aaf5\",\"name\":\"Notch\",\"profileActions\":[]}", "notch");
        Check.equal("Notch", profile.name(), "top-level name, not the textures property");
        Check.equal(UUID.fromString("069a79f4-44e9-4726-a5be-fca90e38aaf5"), profile.uuid(), "uuid");
        Check.throwsA(Authenticator.AuthException.class,
                () -> MojangAuthenticator.parseProfile("{\"id\":\"069a79f444e94726a5befca90e38aaf5\",\"name\":\"jeb_\"}", "Notch"),
                "name mismatch");
        Check.throwsA(Authenticator.AuthException.class,
                () -> MojangAuthenticator.parseProfile("{\"id\":\"../../etc\",\"name\":\"Notch\"}", "Notch"), "bad uuid");
        Check.throwsA(Authenticator.AuthException.class,
                () -> MojangAuthenticator.parseProfile("{\"id\":", "Notch"), "truncated json");
        Check.equal(Map.of("a", java.util.List.of(1.0, true), "b", "é\n"),
                MiniJson.parse("{\"a\":[1,true],\"b\":\"\\u00e9\\n\"}"), "mini json");
    }

    public static void testServerAliasesShareOneScope() throws Exception {
        try (RelayServer relay = start("servers.allowed", "2b2t.org", "servers.aliases", "connect.2b2t.org=2b2t.org");
             FakeClient alice = FakeClient.login(relay.controlPort(), relay.config().controlPath, "alice", "connect.2b2t.org");
             FakeClient bob = FakeClient.login(relay.controlPort(), relay.config().controlPath, "bob", "2B2T.org:25565")) {
            alice.connectVoice();
            bob.connectVoice();
            bob.send(new ControlPayload.CreateGroup("same server", null, GroupType.NORMAL));
            UUID group = bob.expect(ControlPayload.JoinedGroup.class).group();
            Check.equal(group, alice.expect(ControlPayload.AddGroup.class).group().id(), "alias lands in the canonical scope");
        }
        RelayConfig config = RelayConfig.fromProperties(props("servers.aliases", " Connect.2B2T.org.:25565 = 2b2t.org "));
        Check.equal("2b2t.org", config.canonicalServer("CONNECT.2b2t.org"), "aliases are normalized on both sides");
        Check.equal("constantiam.net", config.canonicalServer("constantiam.net"), "non-aliased host passes through");
        Check.throwsA(IllegalArgumentException.class, () -> RelayConfig.fromProperties(props("servers.aliases", "nope")),
                "malformed alias rejected at startup");
    }

    private static Properties props(String... kv) {
        Properties p = new Properties();
        for (int i = 0; i < kv.length; i += 2) {
            p.setProperty(kv[i], kv[i + 1]);
        }
        return p;
    }

    public static void testServerNameNormalization() {
        Check.equal("2b2t.org", RelayConfig.normalizeServer(" 2B2T.ORG. "), "case + trailing dot");
        Check.equal("2b2t.org", RelayConfig.normalizeServer("2b2t.org:25565"), "port stripped");
        Check.equal("[::1]", RelayConfig.normalizeServer("[::1]:25565"), "ipv6 literal");
    }
}
