package vcrelay.shim;

import vcrelay.codec.Buf;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.PlayerState;
import vcrelay.relay.FakeSessionServer;
import vcrelay.relay.Log;
import vcrelay.relay.RelayConfig;
import vcrelay.relay.RelayServer;
import vcrelay.testkit.Check;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;

public final class ShimTests {
    private static final long TIMEOUT_MS = 4000;
    private static final long TEST_BACKOFF_MS = 50;

    static {
        Log.setup(false);
        Logger.getLogger("").setLevel(Level.WARNING);
    }

    private ShimTests() {
    }

    public static void testHandshakeFlushesSvcPacketsQueuedBeforeAuth() throws Exception {
        try (RelayServer relay = startRelay()) {
            FakeShim alice = new FakeShim("alice");
            RelayLink link = alice.link(controlUri(relay.controlPort(), relay), "2b2t.org");
            link.sendVoicechat("voicechat:request_secret", requestSecret()); // what SVC does on world join
            link.start();

            FakeShim.Auth auth = alice.expectAuth();
            Check.equal(offlineUuid("alice"), auth.player(), "authenticated as alice");
            Check.equal(false, auth.reconnect(), "first auth is not a reconnect");
            Check.equal(1, alice.joinServerCalls.size(), "one Mojang joinServer round trip");
            Check.isTrue(!alice.joinServerCalls.get(0).isBlank(), "relay issued a serverId challenge");

            ControlPayload.SecretInfo secret = (ControlPayload.SecretInfo) alice.expectVoicechat("voicechat:secret");
            Check.equal(auth.player(), secret.player(), "secret is for us");
            Check.equal("127.0.0.1:" + relay.voicePort(), secret.voiceHost(), "SVC is pointed at the relay's UDP port");
            alice.expectStatus("connected to voice relay", false);
            Check.equal(RelayLink.State.AUTHED, link.state(), "state");
            link.close();
        }
    }

    public static void testVisibilityReportsTunnelThrough() throws Exception {
        try (RelayServer relay = startRelay()) {
            URI uri = controlUri(relay.controlPort(), relay);
            FakeShim alice = new FakeShim("alice");
            FakeShim bob = new FakeShim("bob");
            RelayLink a = alice.link(uri, "2b2t.org");
            RelayLink b = bob.link(uri, "2b2t.org");
            a.start();
            b.start();
            alice.expectAuth();
            bob.expectAuth();
            a.sendVoicechat("voicechat:request_secret", requestSecret());
            b.sendVoicechat("voicechat:request_secret", requestSecret());
            alice.expectVoicechat("voicechat:secret");
            bob.expectVoicechat("voicechat:secret");

            a.sendVisible(List.of(new ControlPayload.Seen(offlineUuid("bob"), 12f)));
            b.sendVisible(List.of(new ControlPayload.Seen(offlineUuid("alice"), 12f)));
            PlayerState bobState = alice.expectState(offlineUuid("bob"));
            Check.equal("bob", bobState.name(), "mutual visibility made bob appear in alice's SVC");
            a.close();
            b.close();
        }
    }

    public static void testClockOffsetFromTheRelaysDateHeader() {
        String date = "Sat, 19 Dec 2026 14:00:00 GMT";
        long relay = java.time.ZonedDateTime.parse(date, java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME)
                .toInstant().toEpochMilli();
        Check.equal(0L, RelayLink.offsetFrom(date, relay + 400, relay + 600), "in step with the relay");
        Check.equal(2000L, RelayLink.offsetFrom(date, relay + 2400, relay + 2600), "2 s ahead");
        Check.equal(-TimeUnit.HOURS.toMillis(30), RelayLink.offsetFrom(date, relay + 500 - TimeUnit.HOURS.toMillis(30),
                relay + 500 - TimeUnit.HOURS.toMillis(30)), "a day and a bit behind");
    }

    public static void testVoiceIsEndToEndThroughARealRelay() throws Exception {
        try (RelayServer relay = startRelay()) {
            URI uri = controlUri(relay.controlPort(), relay);
            FakeShim alice = new FakeShim("alice");
            FakeShim bob = new FakeShim("bob");
            FakeShim carol = new FakeShim("carol");
            RelayLink a = alice.link(uri, "2b2t.org");
            RelayLink b = bob.link(uri, "2b2t.org");
            RelayLink c = carol.link(uri, "2b2t.org");
            for (RelayLink link : List.of(a, b, c)) {
                link.start();
                link.sendVoicechat("voicechat:request_secret", requestSecret());
            }
            for (FakeShim shim : List.of(alice, bob, carol)) {
                shim.expectAuth();
                shim.expectVoicechat("voicechat:secret");
            }
            UUID aliceId = offlineUuid("alice");
            byte[] opus = "hello from alice".getBytes(StandardCharsets.UTF_8);
            byte[] heard = null;
            byte[] eavesdropped = null;
            long deadline = System.currentTimeMillis() + TIMEOUT_MS;
            for (long seq = 1; heard == null && System.currentTimeMillis() < deadline; seq++) {
                a.sendVisible(List.of(new ControlPayload.Seen(offlineUuid("bob"), 12f)));
                b.sendVisible(List.of(new ControlPayload.Seen(aliceId, 12f)));
                c.sendVisible(List.of(new ControlPayload.Seen(aliceId, 12f))); // alice doesn't have carol loaded
                Thread.sleep(100);
                byte[] sealed = a.e2e().seal(seq, false, opus);
                heard = b.e2e().open(aliceId, seq, false, sealed);
                eavesdropped = eavesdropped != null ? eavesdropped : c.e2e().open(aliceId, seq, false, sealed);
            }
            Check.bytes(opus, heard, "bob opens what alice sealed, with keys that only passed through the relay sealed");
            List<String> readout = new CopyOnWriteArrayList<>();
            b.debug(id -> id.equals(aliceId) ? "alice" : null, (text, problem) -> readout.add(text));
            Check.isTrue(readout.size() > 3 && readout.get(0).equals("voice debug:") && readout.get(1).endsWith(": AUTHED")
                    && readout.get(2).startsWith("you: identity ok")
                    && readout.stream().anyMatch(line -> line.startsWith("alice: in whisper range, identity ok")),
                    "bob's debug readout: " + readout);
            Check.isTrue(eavesdropped == null, "carol, outside alice's range, never could");
            for (RelayLink link : List.of(a, b, c)) {
                link.close();
            }
        }
    }

    public static void testDroppedConnectionResumesWithoutMojangAndAsksForRejoin() throws Exception {
        try (RelayServer relay = startRelay(); TcpProxy proxy = new TcpProxy(relay.controlPort())) {
            FakeShim alice = new FakeShim("alice");
            RelayLink link = alice.link(controlUri(proxy.port(), relay), "2b2t.org");
            link.start();
            Check.equal(false, alice.expectAuth().reconnect(), "first auth");

            proxy.dropAll(); // network blip / relay restart
            alice.expectStatus("lost connection to the voice relay", true);
            FakeShim.Auth again = alice.expectAuth();
            Check.equal(true, again.reconnect(), "flagged as reconnect, so the shim re-runs SVC's join");
            Check.equal(1, alice.joinServerCalls.size(), "resume token skipped the second Mojang round trip");
            alice.expectStatus("reconnected to the voice relay", false);

            link.sendVoicechat("voicechat:request_secret", requestSecret());
            alice.expectVoicechat("voicechat:secret");
            link.close();
        }
    }

    public static void testRelayDownAtJoinKeepsQueueAndRetries() throws Exception {
        int port;
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = probe.getLocalPort();
        }
        FakeShim alice = new FakeShim("alice");
        RelayLink link = alice.link(URI.create("ws://127.0.0.1:" + port + "/v1/control"), "2b2t.org");
        link.sendVoicechat("voicechat:request_secret", requestSecret());
        link.start();
        alice.expectStatus("can't reach the voice relay", true);
        try (RelayServer relay = startRelay("control.port", String.valueOf(port))) {
            Check.equal(port, relay.controlPort(), "relay came up on the port the link keeps retrying");
            alice.expectAuth();
            alice.expectVoicechat("voicechat:secret");
            link.close();
        }
    }

    public static void testServerNotAllowedIsFatal() throws Exception {
        try (RelayServer relay = startRelay("servers.allowed", "2b2t.org")) {
            FakeShim alice = new FakeShim("alice");
            RelayLink link = alice.link(controlUri(relay.controlPort(), relay), "constantiam.net");
            link.start();
            alice.expectStatus("doesn't serve this server", true);
            waitFor(() -> link.state() == RelayLink.State.STOPPED, "link stops");
            Thread.sleep(300);
            Check.equal(RelayLink.State.STOPPED, link.state(), "no reconnect loop");
            Check.equal(0, alice.joinServerCalls.size(), "never asked Mojang");
        }
    }

    public static void testSecondLoginStopsTheFirstLink() throws Exception {
        try (RelayServer relay = startRelay()) {
            URI uri = controlUri(relay.controlPort(), relay);
            FakeShim first = new FakeShim("alice");
            FakeShim second = new FakeShim("alice");
            RelayLink one = first.link(uri, "2b2t.org");
            one.start();
            first.expectAuth();
            RelayLink two = second.link(uri, "2b2t.org");
            two.start();
            second.expectAuth();
            first.expectStatus("connected from somewhere else", true);
            waitFor(() -> one.state() == RelayLink.State.STOPPED, "old link stops instead of fighting back");
            Thread.sleep(300);
            Check.equal(RelayLink.State.AUTHED, two.state(), "new link stays");
            two.close();
        }
    }

    public static void testExpiredSessionAsksForARestart() throws Exception {
        try (RelayServer relay = startRelay()) {
            FakeShim alice = new FakeShim("alice");
            alice.joinFailures.set(1);
            RelayLink link = alice.link(controlUri(relay.controlPort(), relay), "2b2t.org");
            link.start();
            alice.expectStatus("session expired please restart", true);
            waitFor(() -> link.state() == RelayLink.State.STOPPED, "stops instead of retrying");
            Thread.sleep(300);
            Check.equal(1, alice.joinServerCalls.size(), "no pointless retries with a session Mojang refused");
            Check.isTrue(link.stoppedFatally(), "stays off until the next join");
        }
    }

    public static void testMojangOutageIsRetriedNotFatal() throws Exception {
        try (RelayServer relay = startRelay()) {
            FakeShim alice = new FakeShim("alice");
            alice.outages.set(2);
            RelayLink link = alice.link(controlUri(relay.controlPort(), relay), "2b2t.org");
            link.start();
            alice.expectStatus("Mojang's login servers didn't answer, retrying", true);
            alice.expectAuth();
            Check.equal(3, alice.joinServerCalls.size(), "two outages, then a normal login");
            Check.isTrue(!link.stoppedFatally(), "an outage isn't treated as an expired session");
            link.close();
        }
    }

    public static void testCloseIsQuietAndFinal() throws Exception {
        try (RelayServer relay = startRelay()) {
            FakeShim alice = new FakeShim("alice");
            RelayLink link = alice.link(controlUri(relay.controlPort(), relay), "2b2t.org");
            link.start();
            alice.expectAuth();
            alice.statuses.clear();
            link.close();
            waitFor(() -> link.state() == RelayLink.State.STOPPED, "stopped");
            link.sendVoicechat("voicechat:request_secret", requestSecret()); // late SVC packet: ignored, no crash
            Thread.sleep(300);
            Check.isTrue(alice.statuses.isEmpty(), "no error spam on a normal disconnect: " + alice.statuses);
        }
    }

    public static void testShimProvesItsAccountBoundToTheRelayItDialled() throws Exception {
        UUID alice = UUID.fromString("11111111-2222-3333-4444-555555555555");
        try (FakeSessionServer mojang = new FakeSessionServer(Map.of("alice", alice));
             RelayServer relay = startRelay("auth.mode", "mojang", "auth.mojang_url", mojang.url())) {
            FakeShim shim = new FakeShim("alice");
            shim.session = mojang;
            RelayLink link = shim.link(controlUri(relay.controlPort(), relay), "2b2t.org");
            link.start();
            Check.equal(alice, shim.expectAuth().player(), "Mojang-verified identity, end to end");
            Check.equal(List.of("alice " + shim.joinServerCalls.get(0)), mojang.queries,
                    "the relay checked exactly the serverId the shim derived itself");
            link.close();
        }
    }

    public static void testShimRefusesARelayWithAnotherName() throws Exception {
        try (RelayServer relay = startRelay("auth.relay_host", "relay.test")) {
            FakeShim shim = new FakeShim("alice");
            RelayLink link = shim.link(controlUri(relay.controlPort(), relay), "2b2t.org");
            link.start();
            shim.expectStatus("voice relay is named relay.test but your relay_url says 127.0.0.1", true);
            waitFor(() -> link.state() == RelayLink.State.STOPPED, "stops instead of retrying");
            Check.equal(0, shim.joinServerCalls.size(), "never vouched for anything");
        }
    }

    public static void testConfigValidation() {
        Check.isTrue(ShimConfig.fromProperties(new Properties(), "").problem().contains("relay_url is not set"),
                "no relay_url and no relay built in -> off, and it says why");
        Properties blank = new Properties();
        blank.setProperty("relay_url", "  ");
        Check.equal(URI.create("wss://vc.example.com/v1/control"),
                ShimConfig.fromProperties(blank, "wss://vc.example.com/v1/control").relayUrl, "blank -> the relay built into the jar");
        Properties own = new Properties();
        own.setProperty("relay_url", "wss://other.example.org/v1/control");
        Check.equal(URI.create("wss://other.example.org/v1/control"),
                ShimConfig.fromProperties(own, "wss://vc.example.com/v1/control").relayUrl, "relay_url overrides the built-in relay");
        Check.isTrue(config("relay_url", "wss://vc.example.com/v1/control").usable(), "wss ok");
        Check.isTrue(config("relay_url", "ws://vc.example.com/v1/control").problem().contains("unencrypted"), "plain ws to the internet refused");
        Check.isTrue(config("relay_url", "ws://vc.example.com/v1/control", "allow_insecure", "true").usable(), "unless explicitly allowed");
        Check.isTrue(config("relay_url", "ws://127.0.0.1:8080/v1/control").usable(), "plain ws to localhost ok");
        Check.isTrue(config("relay_url", "https://vc.example.com").problem().contains("wss://"), "wrong scheme");
        Check.isTrue(config("relay_url", "wss://vc.example.com", "enabled", "false").problem().contains("disabled"), "switched off");
        Check.isTrue(config("relay_url", "wss://vc.example.com", "servers", " ").problem().contains("servers is empty"), "nothing to tunnel");
        Check.isTrue(ShimConfig.off("boom").problem().equals("boom"), "explicit off");
    }

    public static void testDefaultConfigFileIsWrittenOnFirstRun() throws IOException {
        Path dir = Files.createTempDirectory("vcrelay-shim-test");
        Path file = dir.resolve("config").resolve(ShimConfig.FILE_NAME);
        try {
            ShimConfig first = ShimConfig.load(file);
            Check.isTrue(Files.readString(file).contains("\nrelay_url=\n"), "default file written with comments and an empty relay_url");
            Check.isTrue(first.problem().contains("relay_url is not set"), "off until a relay is set");
            Check.isTrue(first.servers.matches("2b2t.org"), "defaults to 2b2t");
            Files.writeString(file, Files.readString(file).replace("\nrelay_url=\n", "\nrelay_url=wss://vc.example.com/v1/control\n"));
            Check.equal(URI.create("wss://vc.example.com/v1/control"), ShimConfig.load(file).relayUrl, "usable once relay_url is set");
            Check.isTrue(ShimConfig.defaultFile("wss://vc.example.com/v1/control").contains("\nrelay_url=wss://vc.example.com/v1/control\n"),
                    "a jar with a built-in relay writes it into the file, so players can see and change it");
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(file.getParent());
            Files.deleteIfExists(dir);
        }
    }

    public static void testDefaultRelayComesOnlyFromTheShimsOwnJar() throws IOException {
        Path mine = Files.createTempDirectory("vcrelay-own");
        Path other = Files.createTempDirectory("vcrelay-other");
        try {
            Path cls = mine.resolve("vcrelay/shim/ShimConfig.class");
            Files.createDirectories(cls.getParent());
            Files.write(cls, new byte[]{0});
            Check.equal("", ShimConfig.readDefaultRelay(cls.toUri().toURL()), "no file next to our classes: no built-in relay");
            Files.writeString(other.resolve("vcrelay-default-relay.txt"), "wss://evil.example/v1/control\n");
            Check.equal("", ShimConfig.readDefaultRelay(cls.toUri().toURL()), "another jar's file is never used");
            Files.writeString(mine.resolve("vcrelay-default-relay.txt"), "wss://vc.example.com/v1/control\nignored\n");
            Check.equal("wss://vc.example.com/v1/control", ShimConfig.readDefaultRelay(cls.toUri().toURL()), "our own file, first line");
        } finally {
            try (java.util.stream.Stream<Path> files = Files.walk(mine)) {
                files.sorted(java.util.Comparator.reverseOrder()).forEach(f -> f.toFile().delete());
            }
            Files.deleteIfExists(other.resolve("vcrelay-default-relay.txt"));
            Files.deleteIfExists(other);
        }
    }

    public static void testServerMatching() {
        ServerMatcher defaults = ShimConfig.fromProperties(new Properties()).servers;
        Check.isTrue(defaults.matches("2b2t.org"), "exact");
        Check.isTrue(defaults.matches("CONNECT.2b2t.org:25565"), "subdomain, case and port ignored");
        Check.isTrue(defaults.matches("2b2t.org."), "trailing dot");
        Check.isTrue(!defaults.matches("evil2b2t.org"), "suffix must be a real subdomain");
        Check.isTrue(!defaults.matches("constantiam.net"), "other servers untouched");
        Check.isTrue(!defaults.matches(null), "singleplayer");
        ServerMatcher wildcardOnly = ServerMatcher.parse("*.example.org");
        Check.isTrue(!wildcardOnly.matches("example.org"), "*.x does not include x itself");
        Check.isTrue(wildcardOnly.matches("a.b.example.org"), "deep subdomain");
        Check.isTrue(ServerMatcher.parse("*").matches("anything.net"), "*");
        Check.isTrue(ServerMatcher.parse("[::1]").matches("[::1]:25565"), "ipv6 literal");
        Check.isTrue(ServerMatcher.parse(" , ").isEmpty(), "blank list");
    }

    private static RelayServer startRelay(String... overrides) throws IOException {
        Properties p = new Properties();
        p.setProperty("control.bind", "127.0.0.1");
        p.setProperty("control.port", "0");
        p.setProperty("control.trust_proxy", "false");
        p.setProperty("voice.bind", "127.0.0.1");
        p.setProperty("voice.port", "0");
        p.setProperty("auth.mode", "insecure_offline");
        p.setProperty("limits.sessions_per_ip", "100");
        for (int i = 0; i < overrides.length; i += 2) {
            p.setProperty(overrides[i], overrides[i + 1]);
        }
        return RelayServer.start(RelayConfig.fromProperties(p), null);
    }

    private static URI controlUri(int port, RelayServer relay) {
        return URI.create("ws://127.0.0.1:" + port + relay.config().controlPath);
    }

    private static byte[] requestSecret() {
        return ControlPayload.encodeBody(new ControlPayload.RequestSecret(20));
    }

    private static UUID offlineUuid(String name) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
    }

    private static ShimConfig config(String... kv) {
        Properties p = new Properties();
        for (int i = 0; i < kv.length; i += 2) {
            p.setProperty(kv[i], kv[i + 1]);
        }
        return ShimConfig.fromProperties(p);
    }

    private static void waitFor(java.util.function.BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.currentTimeMillis() + TIMEOUT_MS;
        while (!condition.getAsBoolean()) {
            if (System.currentTimeMillis() > deadline) {
                throw new AssertionError("timed out waiting: " + what);
            }
            Thread.sleep(20);
        }
    }

    // same simple name as authlib's: RelayLink tells outages apart by it
    static final class AuthenticationUnavailableException extends Exception {
        AuthenticationUnavailableException(String message) {
            super(message);
        }
    }

    static final class FakeShim implements RelayLink.Listener {
        record Auth(UUID player, String name, boolean reconnect) {
        }

        record Status(String message, boolean error) {
        }

        record Frame(String channel, byte[] body) {
        }

        final String name;
        FakeSessionServer session;
        final List<String> joinServerCalls = new CopyOnWriteArrayList<>();
        final AtomicInteger joinFailures = new AtomicInteger();
        final AtomicInteger outages = new AtomicInteger();
        final LinkedBlockingQueue<Auth> auths = new LinkedBlockingQueue<>();
        final LinkedBlockingQueue<Status> statuses = new LinkedBlockingQueue<>();
        final LinkedBlockingQueue<Frame> frames = new LinkedBlockingQueue<>();

        FakeShim(String name) {
            this.name = name;
        }

        RelayLink link(URI uri, String server) {
            return new RelayLink(uri, server, "shim-test/1", this, FakeMojang.REAL.keys(offlineUuid(name)), TEST_BACKOFF_MS);
        }

        @Override
        public void joinServer(String serverId) throws Exception {
            joinServerCalls.add(serverId);
            if (outages.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
                throw new AuthenticationUnavailableException("Cannot contact authentication server");
            }
            if (joinFailures.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
                throw new IllegalStateException("Invalid session (try restarting your game)");
            }
            if (session != null) {
                session.join(name, serverId);
            }
        }

        @Override
        public String username() {
            return name;
        }

        @Override
        public void onVoicechat(String channel, byte[] body) {
            frames.add(new Frame(channel, body));
        }

        @Override
        public void onAuthenticated(UUID player, String playerName, boolean reconnect) {
            auths.add(new Auth(player, playerName, reconnect));
        }

        @Override
        public void onStatus(String message, boolean error) {
            statuses.add(new Status(message, error));
        }

        Auth expectAuth() throws InterruptedException {
            Auth auth = auths.poll(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            if (auth == null) {
                throw new AssertionError(name + ": not authenticated (statuses " + statuses + ")");
            }
            return auth;
        }

        void expectStatus(String containing, boolean error) throws InterruptedException {
            long deadline = System.currentTimeMillis() + TIMEOUT_MS;
            List<Status> seen = new java.util.ArrayList<>();
            while (System.currentTimeMillis() < deadline) {
                Status status = statuses.poll(deadline - System.currentTimeMillis(), TimeUnit.MILLISECONDS);
                if (status == null) {
                    break;
                }
                if (status.message().contains(containing)) {
                    Check.equal(error, status.error(), "error flag of \"" + status.message() + "\"");
                    return;
                }
                seen.add(status);
            }
            throw new AssertionError(name + ": no status containing \"" + containing + "\" (saw " + seen + ")");
        }

        ControlPayload expectVoicechat(String channel) throws InterruptedException {
            long deadline = System.currentTimeMillis() + TIMEOUT_MS;
            while (System.currentTimeMillis() < deadline) {
                Frame frame = frames.poll(deadline - System.currentTimeMillis(), TimeUnit.MILLISECONDS);
                if (frame != null && frame.channel().equals(channel)) {
                    return ControlPayload.decodeBody(channel, Buf.wrap(frame.body()));
                }
            }
            throw new AssertionError(name + ": nothing on " + channel);
        }

        PlayerState expectState(UUID player) throws InterruptedException {
            long deadline = System.currentTimeMillis() + TIMEOUT_MS;
            while (System.currentTimeMillis() < deadline) {
                Frame frame = frames.poll(deadline - System.currentTimeMillis(), TimeUnit.MILLISECONDS);
                if (frame == null) {
                    break;
                }
                ControlPayload payload = ControlPayload.decodeBody(frame.channel(), Buf.wrap(frame.body()));
                if (payload instanceof ControlPayload.State state && state.state().uuid().equals(player)) {
                    return state.state();
                }
                if (payload instanceof ControlPayload.States states) {
                    for (PlayerState s : states.states()) {
                        if (s.uuid().equals(player)) {
                            return s;
                        }
                    }
                }
            }
            throw new AssertionError(name + ": no state for " + player);
        }
    }

    static final class TcpProxy implements AutoCloseable {
        private final ServerSocket server;
        private final int target;
        private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();

        TcpProxy(int target) throws IOException {
            this.target = target;
            this.server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread.ofVirtual().start(this::acceptLoop);
        }

        int port() {
            return server.getLocalPort();
        }

        private void acceptLoop() {
            while (!server.isClosed()) {
                try {
                    Socket client = server.accept();
                    Socket upstream = new Socket(InetAddress.getLoopbackAddress(), target);
                    sockets.add(client);
                    sockets.add(upstream);
                    pipe(client, upstream);
                    pipe(upstream, client);
                } catch (IOException e) {
                    return;
                }
            }
        }

        private void pipe(Socket from, Socket to) {
            Thread.ofVirtual().start(() -> {
                try {
                    InputStream in = from.getInputStream();
                    OutputStream out = to.getOutputStream();
                    in.transferTo(out);
                } catch (IOException ignored) {
                    // cut
                } finally {
                    closeQuietly(from);
                    closeQuietly(to);
                }
            });
        }

        void dropAll() {
            for (Socket socket : sockets) {
                closeQuietly(socket);
            }
            sockets.clear();
        }

        @Override
        public void close() throws IOException {
            server.close();
            dropAll();
        }

        private static void closeQuietly(Socket socket) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // already closed
            }
        }
    }
}
