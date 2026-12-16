package vcrelay.relay;

import vcrelay.codec.ControlPayload;
import vcrelay.codec.VoicePacket;
import vcrelay.testkit.Check;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.Random;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;

public final class RelaySecurityTests {
    private static final byte[] OPUS = {1, 2, 3};

    static {
        Log.setup(false);
        Logger.getLogger("").setLevel(Level.SEVERE);
    }

    private RelaySecurityTests() {
    }

    public static void testPingFloodIsCutAndOthersStayServed() throws Exception {
        try (RelayServer relay = start()) {
            Socket[] attackers = new Socket[4];
            boolean[] cut = new boolean[attackers.length];
            for (int i = 0; i < attackers.length; i++) {
                attackers[i] = upgrade(relay, null);
                OutputStream out = attackers[i].getOutputStream();
                byte[] payload = new byte[125];
                try {
                    for (int p = 0; p < 40; p++) {
                        out.write(maskedFrame(0x9, payload)); // never reads a single pong
                        out.flush();
                        Thread.sleep(2);
                    }
                } catch (IOException e) {
                    cut[i] = true; // the relay already hung up on us
                }
            }
            long start = System.currentTimeMillis();
            try (FakeClient bob = FakeClient.login(relay.controlPort(), relay.config().controlPath, "bob", "2b2t.org")) {
                bob.connectVoice();
            }
            Check.isTrue(System.currentTimeMillis() - start < 5000, "an honest client still logs in and connects voice");
            for (int i = 0; i < attackers.length; i++) {
                int code;
                try {
                    code = readCloseCode(attackers[i]);
                } catch (java.net.SocketTimeoutException e) {
                    code = 0; // still open: not cut off
                } catch (IOException e) {
                    code = -1; // reset by the relay
                }
                Check.isTrue(cut[i] || code == 1008 || code == -1, "ping flooder " + i + " is disconnected (got " + code + ")");
            }
            for (Socket s : attackers) {
                s.close();
            }
        }
    }

    public static void testBrowserOriginIsRejected() throws Exception {
        try (RelayServer relay = start(); Socket s = new Socket(InetAddress.getLoopbackAddress(), relay.controlPort())) {
            s.getOutputStream().write(upgradeRequest(relay, "https://evil.example").getBytes(StandardCharsets.US_ASCII));
            String status = new String(s.getInputStream().readNBytes(12), StandardCharsets.US_ASCII);
            Check.equal("HTTP/1.1 403", status, "a web page can't open relay connections through its visitors' browsers");
        }
    }

    public static void testRelayCapsTotalSessions() throws Exception {
        try (RelayServer relay = start("limits.max_sessions", "2");
             FakeClient a = FakeClient.login(relay.controlPort(), relay.config().controlPath, "alice", "2b2t.org");
             FakeClient b = FakeClient.login(relay.controlPort(), relay.config().controlPath, "bob", "2b2t.org");
             FakeClient c = FakeClient.open(relay.controlPort(), relay.config().controlPath, "carol")) {
            Check.isTrue(a.uuid != null && b.uuid != null, "two sessions fill the relay");
            long deadline = System.currentTimeMillis() + 10_000;
            while (c.closedWithCode < 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            Check.equal(1008, c.closedWithCode, "the third connection is refused when the relay is full");
        }
    }

    public static void testResumeTokensAreSingleUseAndOnePerAccount() {
        SessionTokens tokens = new SessionTokens(3600);
        Authenticator.Profile alice = new Authenticator.Profile(UUID.randomUUID(), "alice");
        String home = "203.0.113.7";
        String first = tokens.issue(alice, home).token();
        Check.equal(alice, tokens.redeem(first, home), "a token works once");
        Check.equal(null, tokens.redeem(first, home), "and never again");
        String older = tokens.issue(alice, home).token();
        String newer = tokens.issue(alice, home).token();
        Check.equal(null, tokens.redeem(older, home), "a new token for the account revokes the old one (a leaked token dies)");
        Check.equal(alice, tokens.redeem(newer, home), "the newest works");
        String copied = tokens.issue(alice, home).token();
        Check.equal(null, tokens.redeem(copied, "198.51.100.9"), "a copied token is refused from another address");
        Check.equal(null, tokens.redeem(copied, home), "and that attempt used it up");
        String v6 = tokens.issue(alice, AddressLimits.key("2001:db8:1:2::10")).token();
        Check.equal(alice, tokens.redeem(v6, AddressLimits.key("2001:db8:1:2::99")), "IPv6: same /64 is the same place");
        for (int i = 0; i < 100; i++) {
            tokens.issue(alice, home);
        }
        Check.equal(1, tokens.size(), "one live token per account, however often it logs in");
    }

    public static void testResumeTokenRotatesEndToEnd() throws Exception {
        try (RelayServer relay = start()) {
            String token;
            try (FakeClient a = FakeClient.login(relay.controlPort(), relay.config().controlPath, "alice", "2b2t.org")) {
                token = a.resumeToken;
            }
            try (FakeClient again = FakeClient.open(relay.controlPort(), relay.config().controlPath, "alice")) {
                again.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "t/1", "2b2t.org", token));
                ControlPayload.AuthOk ok = again.expect(ControlPayload.AuthOk.class);
                Check.isTrue(!ok.resumeToken().equals(token), "resuming hands out a fresh token");
            }
            try (FakeClient replay = FakeClient.open(relay.controlPort(), relay.config().controlPath, "alice")) {
                replay.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "t/1", "2b2t.org", token));
                replay.expect(ControlPayload.Challenge.class); // used token: back to a full Mojang login
            }
        }
    }

    public static void testLoginBudgetPerAddress() throws Exception {
        try (RelayServer relay = start("limits.logins_per_address_per_minute", "2");
             FakeClient a = FakeClient.login(relay.controlPort(), relay.config().controlPath, "alice", "2b2t.org");
             FakeClient b = FakeClient.login(relay.controlPort(), relay.config().controlPath, "bob", "2b2t.org");
             FakeClient c = FakeClient.open(relay.controlPort(), relay.config().controlPath, "carol")) {
            Check.isTrue(a.uuid != null && b.uuid != null, "two logins spend the budget");
            c.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "t/1", "2b2t.org", null));
            c.expect(ControlPayload.Challenge.class);
            c.send(new ControlPayload.Verify("carol"));
            Check.equal("auth_busy", c.expect(ControlPayload.RelayError.class).code(),
                    "one address can't spend the relay's whole Mojang budget");
        }
    }

    public static void testReplayedVoiceIsDropped() throws Exception {
        try (RelayServer relay = start();
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob")) {
            alice.sees(bob.uuid, 5);
            bob.sees(alice.uuid, 5);
            Thread.sleep(150);
            alice.mic(OPUS, 1, false);
            Check.equal(1L, bob.expectVoice(VoicePacket.PlayerSound.class).sequence(), "genuine packet delivered");
            alice.replayLast();
            bob.expectSilence(250); // same bytes again: replay filter
            alice.mic(OPUS, 1, false);
            bob.expectSilence(250);
            alice.mic(OPUS, 2, false);
            Check.equal(2L, bob.expectVoice(VoicePacket.PlayerSound.class).sequence(), "the next sequence still flows");
            alice.mic(OPUS, 300, false);
            bob.expectVoice(VoicePacket.PlayerSound.class);
            alice.mic(OPUS, 0, false);
            Check.equal(0L, bob.expectVoice(VoicePacket.PlayerSound.class).sequence(), "a mic restart is allowed");
            alice.replayLast();
            bob.expectSilence(250);
        }
    }

    public static void testFarAwayEavesdropperHearsNothing() throws Exception {
        try (RelayServer relay = start("groups.enabled", "false");
             FakeClient alice = onVoice(relay, "alice");
             FakeClient mallory = onVoice(relay, "mallory")) {
            mallory.sees(alice.uuid, 1); // claims to stand right next to alice
            alice.sees();
            Thread.sleep(150);
            alice.mic(OPUS, 1, false);
            alice.mic(OPUS, 2, true);
            Check.isTrue(noAudio(mallory.collectVoice(300)), "out of render: hears nothing, whatever it claims");

            alice.sees(mallory.uuid, 60);
            Thread.sleep(150);
            alice.mic(OPUS, 3, false);
            Check.isTrue(noAudio(mallory.collectVoice(300)), "beyond 48 blocks by alice's own client: nothing");

            mallory.mic(OPUS, 1, false);
            Check.isTrue(noAudio(alice.collectVoice(300)), "a far speaker can't reach alice");

            alice.sees(mallory.uuid, 30);
            Thread.sleep(150);
            alice.mic(OPUS, 4, false);
            Check.equal(4L, mallory.expectVoice(VoicePacket.PlayerSound.class).sequence(), "control: in range, it hears");
            alice.mic(OPUS, 5, true);
            mallory.expectSilence(300);
        }
    }

    public static void testVoiceSessionsPerAddressAreCapped() throws Exception {
        try (RelayServer relay = start("limits.voice_sessions_per_ip", "2");
             FakeClient alice = onVoice(relay, "alice");
             FakeClient bob = onVoice(relay, "bob");
             FakeClient carol = FakeClient.login(relay.controlPort(), relay.config().controlPath, "carol", "2b2t.org")) {
            Check.isTrue(alice.uuid != null && bob.uuid != null, "two voice sessions from this address");
            carol.prepareVoice();
            carol.sendVoice(new VoicePacket.Authenticate(carol.uuid, carol.secret()));
            Check.equal(java.util.List.of(), carol.collectVoice(400),
                    "a third voice session aimed at the same address gets no answer");
        }
    }

    private static boolean noAudio(java.util.List<VoicePacket> received) {
        return received.stream().noneMatch(p -> p instanceof VoicePacket.PlayerSound || p instanceof VoicePacket.GroupSound
                || p instanceof VoicePacket.LocationSound);
    }

    public static void testReplayFilterRemembersAndForgets() {
        ReplayFilter filter = new ReplayFilter();
        Random random = new Random(7);
        byte[] first = new byte[12];
        random.nextBytes(first);
        Check.isTrue(filter.firstSeen(first), "new IV");
        Check.isTrue(!filter.firstSeen(first.clone()), "same IV again: replay");
        for (int i = 0; i < ReplayFilter.CAPACITY; i++) {
            byte[] iv = new byte[12];
            random.nextBytes(iv);
            filter.firstSeen(iv);
        }
        Check.isTrue(filter.firstSeen(first), "fixed memory: the oldest IVs are forgotten");
        byte[] recent = new byte[12];
        random.nextBytes(recent);
        filter.firstSeen(recent);
        Check.isTrue(!filter.firstSeen(recent), "recent ones are still caught after evictions");
    }

    public static void testAddressKeysGroupIpv6By64() {
        Check.equal(AddressLimits.key("2001:db8:1:2:aaaa::1"), AddressLimits.key("2001:db8:1:2:ffff::9"), "same /64");
        Check.isTrue(!AddressLimits.key("2001:db8:1:2::1").equals(AddressLimits.key("2001:db8:1:3::1")), "other /64");
        Check.equal("203.0.113.7", AddressLimits.key("203.0.113.7"), "IPv4 as is");
    }

    public static void testLoggedClientStringsArePrintable() {
        Check.equal("evil?INFO forged?", ControlSession.printable("evil\nINFO forged\u0007", 64), "no line breaks or control chars");
        Check.equal(64, ControlSession.printable("x".repeat(500), 64).length(), "bounded");
    }

    public static void testPresenceFeedLinesAreBounded() throws IOException {
        String huge = "data: " + "x".repeat(100_000) + "\n";
        InputStream in = new ByteArrayInputStream((huge + "data: ok\n").getBytes(StandardCharsets.UTF_8));
        Check.equal("", PresenceTracker.readLine(in), "an oversized line is skipped, not buffered");
        Check.equal("data: ok", PresenceTracker.readLine(in), "the stream continues");
        Check.equal(null, PresenceTracker.readLine(in), "end");
    }

    public static void testReplayFilterShrugsOffCraftedCollisions() {
        long g = 0x9E3779B97F4A7C15L;
        long inverse = g;
        for (int i = 0; i < 5; i++) {
            inverse *= 2 - g * inverse;
        }
        ReplayFilter filter = new ReplayFilter();
        byte[] iv = new byte[12];
        long start = System.nanoTime();
        for (long i = 0; i < 2L * ReplayFilter.CAPACITY; i++) {
            long key = ((5L << 40) | i) * inverse; // every one of these hit the same slot of the old, public hash
            java.nio.ByteBuffer.wrap(iv).putLong(0, key);
            Check.isTrue(filter.firstSeen(iv.clone()), "a new IV is accepted");
        }
        long ms = (System.nanoTime() - start) / 1_000_000;
        Check.isTrue(ms < 5000, "262k crafted IVs took " + ms + " ms (one account used to stall the voice thread)");
    }

    public static void testReplayFilterKeepsEveryRecentIv() {
        ReplayFilter filter = new ReplayFilter();
        Random random = new Random(11);
        int total = 3 * ReplayFilter.CAPACITY;
        long[] keys = new long[total];
        for (int i = 0; i < total; i++) {
            keys[i] = random.nextLong() | 1;
            Check.isTrue(filter.firstSeen(iv(keys[i])), "new IV");
            if (i % 997 == 0 && i > 0) {
                for (int k = 0; k < 8; k++) {
                    int back = random.nextInt(Math.min(i, ReplayFilter.CAPACITY - 1)) + 1;
                    Check.isTrue(!filter.firstSeen(iv(keys[i - back])), "IV " + back + " back is still remembered after deletions");
                }
            }
        }
    }

    private static byte[] iv(long key) {
        byte[] iv = new byte[12];
        java.nio.ByteBuffer.wrap(iv).putLong(0, key);
        return iv;
    }

    public static void testLoginsInProgressCantFillTheRelay() throws Exception {
        try (RelayServer relay = start("limits.max_pending", "2")) {
            FakeClient idle1 = FakeClient.open(relay.controlPort(), relay.config().controlPath, "idle1");
            FakeClient idle2 = FakeClient.open(relay.controlPort(), relay.config().controlPath, "idle2");
            Thread.sleep(200);
            try (FakeClient idle3 = FakeClient.open(relay.controlPort(), relay.config().controlPath, "idle3")) {
                long deadline = System.currentTimeMillis() + 10_000;
                while (idle3.closedWithCode < 0 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(20);
                }
                Check.equal(1008, idle3.closedWithCode, "a third connection that isn't logged in is refused");
            }
            idle1.close();
            Thread.sleep(300);
            try (FakeClient alice = FakeClient.login(relay.controlPort(), relay.config().controlPath, "alice", "2b2t.org");
                 FakeClient bob = FakeClient.login(relay.controlPort(), relay.config().controlPath, "bob", "2b2t.org")) {
                Check.isTrue(alice.uuid != null && bob.uuid != null, "logged-in players don't count against the limit");
            }
            idle2.close();
        }
    }

    public static void testStalledOrHugeHttpBodiesAreCut() throws Exception {
        com.sun.net.httpserver.HttpServer server = com.sun.net.httpserver.HttpServer.create(
                new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        server.createContext("/stall", exchange -> {
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().write("{\"time\":".getBytes(StandardCharsets.UTF_8));
            exchange.getResponseBody().flush();
            try {
                release.await(30, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        server.createContext("/big", exchange -> {
            byte[] body = new byte[64 * 1024];
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.start();
        java.net.http.HttpClient http = java.net.http.HttpClient.newHttpClient();
        try {
            java.net.URI base = java.net.URI.create("http://127.0.0.1:" + server.getAddress().getPort());
            long start = System.nanoTime();
            boolean timedOut = false;
            try {
                HttpFetch.get(http, java.net.http.HttpRequest.newBuilder(base.resolve("/stall"))
                        .timeout(java.time.Duration.ofSeconds(20)).build(), 1024, java.time.Duration.ofSeconds(1));
            } catch (java.net.http.HttpTimeoutException expected) {
                timedOut = true;
            }
            long ms = (System.nanoTime() - start) / 1_000_000;
            Check.isTrue(timedOut && ms < 5000, "a body that stalls after the headers is cut off (" + ms + " ms)");
            boolean tooBig = false;
            try {
                HttpFetch.get(http, java.net.http.HttpRequest.newBuilder(base.resolve("/big")).build(), 1024,
                        java.time.Duration.ofSeconds(5));
            } catch (IOException e) {
                tooBig = String.valueOf(e.getMessage()).contains("larger");
            }
            Check.isTrue(tooBig, "a body over the limit is refused");
        } finally {
            release.countDown();
            http.shutdownNow();
            server.stop(0);
        }
    }

    public static void testLogLinesCantBeForged() {
        Check.equal("a?b?c\n  next", Log.printable("a\u001bb\u202ec") + "\n  next", "escape and bidi codes are replaced");
        Check.equal("plain", Log.printable("plain"), "untouched");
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
        p.setProperty("limits.voice_sessions_per_ip", "100");
        p.setProperty("limits.logins_per_address_per_minute", "1000");
        for (int i = 0; i < overrides.length; i += 2) {
            p.setProperty(overrides[i], overrides[i + 1]);
        }
        return RelayServer.start(RelayConfig.fromProperties(p), null);
    }

    private static FakeClient onVoice(RelayServer relay, String name) throws Exception {
        FakeClient client = FakeClient.login(relay.controlPort(), relay.config().controlPath, name, "2b2t.org");
        client.connectVoice();
        return client;
    }

    private static String upgradeRequest(RelayServer relay, String origin) {
        return "GET " + relay.config().controlPath + " HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                + "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                + (origin == null ? "" : "Origin: " + origin + "\r\n") + "\r\n";
    }

    private static Socket upgrade(RelayServer relay, String origin) throws IOException {
        Socket s = new Socket(InetAddress.getLoopbackAddress(), relay.controlPort());
        s.getOutputStream().write(upgradeRequest(relay, origin).getBytes(StandardCharsets.US_ASCII));
        InputStream in = s.getInputStream();
        int matched = 0;
        while (matched < 4) { // skip the 101 response headers
            int b = in.read();
            if (b < 0) {
                throw new IOException("closed during upgrade");
            }
            matched = (b == (matched % 2 == 0 ? '\r' : '\n')) ? matched + 1 : (b == '\r' ? 1 : 0);
        }
        return s;
    }

    private static byte[] maskedFrame(int opcode, byte[] payload) {
        byte[] mask = {1, 2, 3, 4};
        byte[] frame = new byte[2 + 4 + payload.length];
        frame[0] = (byte) (0x80 | opcode);
        frame[1] = (byte) (0x80 | payload.length);
        System.arraycopy(mask, 0, frame, 2, 4);
        for (int i = 0; i < payload.length; i++) {
            frame[6 + i] = (byte) (payload[i] ^ mask[i & 3]);
        }
        return frame;
    }

    private static int readCloseCode(Socket s) throws IOException {
        s.setSoTimeout(5000);
        InputStream in = s.getInputStream();
        while (true) {
            int b0 = in.read();
            int b1 = in.read();
            if (b0 < 0 || b1 < 0) {
                return -1;
            }
            int length = b1 & 0x7F;
            if (length == 126) {
                length = (in.read() << 8) | in.read();
            }
            byte[] payload = in.readNBytes(length);
            if ((b0 & 0x0F) == 0x8) {
                return payload.length >= 2 ? ((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF) : 1005;
            }
        }
    }
}
