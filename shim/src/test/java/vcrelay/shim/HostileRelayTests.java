package vcrelay.shim;

import vcrelay.codec.AudioCodec;
import vcrelay.codec.Buf;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.PlayerState;
import vcrelay.codec.Secret;
import vcrelay.relay.Log;
import vcrelay.relay.ws.WebSocketConnection;
import vcrelay.relay.ws.WebSocketServer;
import vcrelay.testkit.Check;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

public final class HostileRelayTests {
    static final UUID PLAYER = UUID.fromString("11111111-2222-3333-4444-555555555555");

    static {
        Log.setup(false);
        Logger.getLogger("").setLevel(Level.WARNING);
    }

    private HostileRelayTests() {
    }

    public static void testRelayTextCannotSpoofChat() throws Exception {
        try (HostileRelay relay = HostileRelay.authenticatingThen(conn -> HostileRelay.send(conn, new ControlPayload.RelayError("x",
                "line one\n§c<Notch> fake chat line\r\u0000\u0007‮" + "A".repeat(400))))) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.start();
            String shown = awaitStatus(shim, "line one");
            Check.isTrue(!shown.contains("\n") && !shown.contains("\r"), "no line breaks: " + shown);
            Check.isTrue(!shown.contains("§"), "no formatting codes: " + shown);
            Check.isTrue(shown.chars().noneMatch(c -> c < 0x20 || c == 0x7f || c == 0x202e), "no control/bidi characters");
            Check.isTrue(shown.length() <= SafeText.MAX_CHARS, "length capped: " + shown.length());
            link.close();
        }
    }

    public static void testUnknownAndUnrequestedFramesNeverReachSvc() throws Exception {
        byte[] secret = secret("127.0.0.1:24454", PLAYER);
        try (HostileRelay relay = HostileRelay.authenticatingThen(conn -> {
            HostileRelay.sendRaw(conn, "voicechat:evil", new byte[]{9}); // not a channel the shim knows
            HostileRelay.sendRaw(conn, "voicechat:secret", secret);       // answers our one request
            HostileRelay.sendRaw(conn, "voicechat:secret", secret);       // unasked: would re-point SVC again
        })) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.sendVoicechat("voicechat:request_secret", requestSecret());
            link.start();
            ShimTests.FakeShim.Frame frame = shim.frames.poll(4, TimeUnit.SECONDS);
            Check.isTrue(frame != null, "the requested secret arrives");
            Check.equal("voicechat:secret", frame.channel(), "channel");
            Check.equal(null, shim.frames.poll(400, TimeUnit.MILLISECONDS), "the unknown frame and the unasked secret don't");
            Check.equal(RelayLink.State.AUTHED, link.state(), "dropping them doesn't hurt the link");
            link.close();
        }
    }

    public static void testMalformedPayloadStopsTheLinkBeforeSvcSeesIt() throws Exception {
        byte[] hugeStates = new Buf().writeInt(Integer.MAX_VALUE).writeBytes(new byte[16]).toByteArray();
        try (HostileRelay relay = HostileRelay.authenticatingThen(conn -> HostileRelay.sendRaw(conn, "voicechat:states", hugeStates))) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.start();
            awaitStatus(shim, "invalid data");
            Check.equal(null, shim.frames.poll(300, TimeUnit.MILLISECONDS), "never handed to SVC");
            waitStopped(link);
            Check.isTrue(link.stoppedFatally(), "fatal: stays off until the next join");
        }
    }

    public static void testSecretCanOnlyPointAtTheRelay() throws Exception {
        for (byte[] bad : List.of(secret("evil.example:24454", PLAYER), secret("", PLAYER), secret("25565", PLAYER),
                secret("127.0.0.1:24454", UUID.randomUUID()))) {
            try (HostileRelay relay = HostileRelay.authenticatingThen(conn -> HostileRelay.sendRaw(conn, "voicechat:secret", bad))) {
                ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
                RelayLink link = shim.link(relay.uri(), "2b2t.org");
                link.sendVoicechat("voicechat:request_secret", requestSecret());
                link.start();
                awaitStatus(shim, "voice is off until you rejoin");
                Check.equal(null, shim.frames.poll(200, TimeUnit.MILLISECONDS), "SVC never sees it");
                waitStopped(link);
            }
        }
    }

    public static void testFloodIsCappedAndHarmless() throws Exception {
        byte[] state = ControlPayload.encodeBody(new ControlPayload.State(new PlayerState(false, false, UUID.randomUUID(), "x", null)));
        try (HostileRelay relay = HostileRelay.authenticatingThen(conn -> {
            for (int i = 0; i < 5000; i++) {
                HostileRelay.sendRaw(conn, "voicechat:state", state);
            }
        })) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.start();
            shim.expectAuth();
            Thread.sleep(1500);
            int delivered = shim.frames.size();
            Check.isTrue(delivered > 0, "some frames delivered");
            Check.isTrue(delivered <= RelayLink.INBOUND_BURST + RelayLink.INBOUND_PER_SECOND * 3,
                    "a flood of 5000 frames is capped, got " + delivered);
            Check.equal(RelayLink.State.AUTHED, link.state(), "still connected");
            link.close();
        }
    }

    public static void testOneLoginPerConnectionAndAtMostThreeInTenMinutes() throws Exception {
        try (HostileRelay relay = new HostileRelay((conn, message) -> {
            if (message instanceof ControlPayload.Hello) {
                for (int i = 0; i < 5; i++) {
                    HostileRelay.send(conn, new ControlPayload.Challenge(Integer.toHexString(1_000_000 + i).repeat(4), "127.0.0.1"));
                }
            } else if (message instanceof ControlPayload.Verify) {
                conn.close(1011, "again"); // ...and make it reconnect to ask again
            }
        }, v -> { })) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.start();
            awaitStatus(shim, "keeps asking for a Mojang login");
            waitStopped(link);
            Check.equal(RelayLink.MAX_JOINS, shim.joinServerCalls.size(), "one login per connection, three in total");
        }
    }

    public static void testDistancesLeaveOnlyAsBands() throws Exception {
        LinkedBlockingQueue<ControlPayload.Visible> received = new LinkedBlockingQueue<>();
        try (HostileRelay relay = new HostileRelay(HostileRelay.authenticating(conn -> { }), received::add)) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.start();
            shim.expectAuth();
            UUID a = UUID.randomUUID();
            UUID b = UUID.randomUUID();
            UUID c = UUID.randomUUID();
            UUID d = UUID.randomUUID();
            link.sendVisible(List.of(new ControlPayload.Seen(a, 3.21f), new ControlPayload.Seen(b, 24.07f),
                    new ControlPayload.Seen(c, 47.9f), new ControlPayload.Seen(d, 731.4f)));
            ControlPayload.Visible visible = received.poll(3, TimeUnit.SECONDS);
            Check.isTrue(visible != null, "visibility arrived");
            Check.equal(24f, find(visible, a), "3.21 -> whisper band");
            Check.equal(48f, find(visible, b), "24.07 -> voice band (outside whisper range)");
            Check.equal(48f, find(visible, c), "47.9 -> voice band");
            Check.isTrue(visible.players().stream().noneMatch(s -> s.player().equals(d)), "out of range: not reported at all");
            link.close();
        }
    }

    public static void testBandsArePinnedOnTheFirstSecret() throws Exception {
        LinkedBlockingQueue<ControlPayload.Visible> received = new LinkedBlockingQueue<>();
        int[] secrets = {0};
        try (HostileRelay relay = new HostileRelay((conn, message) -> {
            if (message instanceof ControlPayload.Hello) {
                HostileRelay.send(conn, new ControlPayload.Challenge("00".repeat(20), "127.0.0.1"));
            } else if (message instanceof ControlPayload.Verify verify) {
                HostileRelay.send(conn, new ControlPayload.AuthOk(PLAYER, verify.username(), "", 0));
            } else if (message instanceof ControlPayload.RequestSecret) {
                double distance = secrets[0]++ == 0 ? 200 : 10; // first: absurdly wide, then: a probe
                HostileRelay.sendRaw(conn, "voicechat:secret", ControlPayload.encodeBody(new ControlPayload.SecretInfo(
                        Secret.random(), 24454, PLAYER, AudioCodec.VOIP, 1275, distance, 1000, false, "127.0.0.1:24454", false)));
            }
        }, received::add)) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.sendVoicechat("voicechat:request_secret", requestSecret());
            link.start();
            shim.expectAuth();
            shim.frames.poll(2, TimeUnit.SECONDS);
            link.sendVoicechat("voicechat:request_secret", requestSecret());
            shim.frames.poll(2, TimeUnit.SECONDS);
            UUID near = UUID.randomUUID();
            UUID mid = UUID.randomUUID();
            UUID far = UUID.randomUUID();
            link.sendVisible(List.of(new ControlPayload.Seen(near, 20f), new ControlPayload.Seen(mid, 40f),
                    new ControlPayload.Seen(far, 150f)));
            ControlPayload.Visible visible = received.poll(3, TimeUnit.SECONDS);
            Check.isTrue(visible != null, "visibility arrived");
            Check.equal(24f, find(visible, near), "20 blocks -> whisper band (the later 10-block probe was ignored)");
            Check.equal(48f, find(visible, mid), "40 blocks -> voice band, capped at 48 (not the relay's 200)");
            Check.isTrue(visible.players().stream().noneMatch(v -> v.player().equals(far)), "150 blocks: not reported at all");
            link.close();
        }
    }

    public static void testLoginAsSomeoneElseIsFatal() throws Exception {
        try (HostileRelay relay = new HostileRelay((conn, message) -> {
            if (message instanceof ControlPayload.Hello) {
                HostileRelay.send(conn, new ControlPayload.Challenge("00".repeat(20), "127.0.0.1"));
            } else if (message instanceof ControlPayload.Verify) {
                HostileRelay.send(conn, new ControlPayload.AuthOk(UUID.randomUUID(), "mallory", "", 0));
            }
        }, v -> { })) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.start();
            awaitStatus(shim, "logged you in as someone else");
            waitStopped(link);
            Check.equal(0, shim.auths.size(), "never treated as authenticated");
        }
    }

    public static void testGroupNamesWithFormattingNeverReachSvc() throws Exception {
        byte[] dirty = ControlPayload.encodeBody(new ControlPayload.AddGroup(
                new vcrelay.codec.ClientGroup(UUID.randomUUID(), "\u00a7cFAKE\u202e", false, false, false, vcrelay.codec.GroupType.NORMAL)));
        byte[] clean = ControlPayload.encodeBody(new ControlPayload.AddGroup(
                new vcrelay.codec.ClientGroup(UUID.randomUUID(), "base crew", false, false, false, vcrelay.codec.GroupType.NORMAL)));
        try (HostileRelay relay = HostileRelay.authenticatingThen(conn -> {
            HostileRelay.sendRaw(conn, "voicechat:add_group", dirty);
            HostileRelay.sendRaw(conn, "voicechat:add_group", clean);
        })) {
            ShimTests.FakeShim shim = new ShimTests.FakeShim("alice");
            RelayLink link = shim.link(relay.uri(), "2b2t.org");
            link.start();
            ShimTests.FakeShim.Frame frame = shim.frames.poll(4, TimeUnit.SECONDS);
            Check.isTrue(frame != null, "the clean group arrives");
            Check.bytes(clean, frame.body(), "only the clean one");
            Check.equal(null, shim.frames.poll(300, TimeUnit.MILLISECONDS), "the dirty one never does");
            link.close();
        }
    }

    public static void testSafeText() {
        Check.equal("a b", SafeText.forChat("a\nb"), "newline -> space");
        Check.equal("red", SafeText.forChat("§cred"), "formatting code removed");
        Check.equal("", SafeText.forChat(null), "null");
        Check.equal("ok", SafeText.forChat("ok\u0000\u001b‮"), "control and bidi characters dropped");
        Check.isTrue(SafeText.forChat("x".repeat(1000)).length() <= SafeText.MAX_CHARS, "capped");
        Check.equal("ab", SafeText.forChat("a\u200b\u2060\ufeff\u00adb"), "zero-width and invisible characters dropped");
        Check.equal("a b", SafeText.forChat("a\u3164\u115f b"), "blank-looking Hangul fillers dropped");
        Check.equal("a b", SafeText.forChat("a\u00a0\u2007b"), "odd spaces become one space");
        String emoji = "x".repeat(9) + "\ud83d\ude00";
        Check.equal("x".repeat(9), SafeText.clean(emoji, 10), "a surrogate pair is never cut in half");
        Check.equal("ab", SafeText.forChat("a\udc00b"), "lone surrogates dropped");
    }

    private static byte[] requestSecret() {
        return ControlPayload.encodeBody(new ControlPayload.RequestSecret(20));
    }

    private static byte[] secret(String voiceHost, UUID player) {
        return ControlPayload.encodeBody(new ControlPayload.SecretInfo(Secret.random(), 24454, player, AudioCodec.VOIP,
                1275, 48, 1000, false, voiceHost, false));
    }

    private static float find(ControlPayload.Visible visible, UUID player) {
        return visible.players().stream().filter(s -> s.player().equals(player)).findFirst().orElseThrow().distance();
    }

    private static void waitStopped(RelayLink link) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 4000;
        while (link.state() != RelayLink.State.STOPPED && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        Check.equal(RelayLink.State.STOPPED, link.state(), "link stopped");
    }

    private static String awaitStatus(ShimTests.FakeShim shim, String containing) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 5000;
        List<String> seen = new java.util.ArrayList<>();
        while (System.currentTimeMillis() < deadline) {
            ShimTests.FakeShim.Status status = shim.statuses.poll(deadline - System.currentTimeMillis(), TimeUnit.MILLISECONDS);
            if (status == null) {
                break;
            }
            if (status.message().contains(containing)) {
                return status.message();
            }
            seen.add(status.message());
        }
        throw new AssertionError("no status containing \"" + containing + "\", saw " + seen);
    }

    static final class HostileRelay implements AutoCloseable {
        private final WebSocketServer server;

        static HostileRelay authenticatingThen(Consumer<WebSocketConnection> attack) throws IOException {
            return new HostileRelay(authenticating(attack), v -> { });
        }

        static BiConsumer<WebSocketConnection, ControlPayload> authenticating(Consumer<WebSocketConnection> attack) {
            return (conn, message) -> {
                if (message instanceof ControlPayload.Hello) {
                    send(conn, new ControlPayload.Challenge("00".repeat(20), "127.0.0.1"));
                } else if (message instanceof ControlPayload.Verify verify) {
                    send(conn, new ControlPayload.AuthOk(PLAYER, verify.username(), "", 0));
                    attack.accept(conn);
                }
            };
        }

        HostileRelay(BiConsumer<WebSocketConnection, ControlPayload> script, Consumer<ControlPayload.Visible> visibleSink)
                throws IOException {
            server = new WebSocketServer(new InetSocketAddress("127.0.0.1", 0), "/v1/control", 1 << 20, false, connection ->
                    new WebSocketServer.Listener() {
                        @Override
                        public void onMessage(byte[] message) {
                            ControlPayload payload = ControlPayload.decodeFrame(message);
                            if (payload instanceof ControlPayload.Visible visible) {
                                visibleSink.accept(visible);
                            } else {
                                script.accept(connection, payload);
                            }
                        }

                        @Override
                        public void onClose(int code, String reason) {
                        }
                    });
            server.start();
        }

        URI uri() {
            return URI.create("ws://127.0.0.1:" + server.port() + "/v1/control");
        }

        static void send(WebSocketConnection connection, ControlPayload payload) {
            sendFrame(connection, ControlPayload.encodeFrame(payload));
        }

        static void sendRaw(WebSocketConnection connection, String channel, byte[] body) {
            sendFrame(connection, new Buf().writeUtf(channel, ControlPayload.CHANNEL_MAX).writeBytes(body).toByteArray());
        }

        private static void sendFrame(WebSocketConnection connection, byte[] frame) {
            try {
                connection.sendBinary(frame);
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public void close() {
            server.close();
        }
    }
}
