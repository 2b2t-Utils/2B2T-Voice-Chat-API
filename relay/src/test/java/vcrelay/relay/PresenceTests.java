package vcrelay.relay;

import com.sun.net.httpserver.HttpServer;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.VoicePacket;
import vcrelay.testkit.Check;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.logging.Level;
import java.util.logging.Logger;

public final class PresenceTests {
    private static final byte[] OPUS = {1, 2, 3};

    static {
        Log.setup(false);
        Logger.getLogger("").setLevel(Level.WARNING);
    }

    private PresenceTests() {
    }

    public static void testVoiceOnlyFlowsBetweenPlayersOnTwoBTwoT() throws Exception {
        UUID alice = OfflineAuthenticator.offlineUuid("alice");
        UUID bob = OfflineAuthenticator.offlineUuid("bob");
        try (FakeTwoBTwoTVc vc = new FakeTwoBTwoTVc();
             RelayServer relay = start(vc, "presence.poll_seconds", "1")) {
            vc.online.add(alice);
            Thread.sleep(1500); // first poll
            try (FakeClient a = onVoice(relay, "alice"); FakeClient b = onVoice(relay, "bob")) {
                Check.equal("not_on_2b2t", b.expect(ControlPayload.RelayError.class).code(), "bob is told why he's silent");
                a.sees(bob, 5);
                b.sees(alice, 5);
                Thread.sleep(200);
                a.mic(OPUS, 1, false);
                b.expectSilence(300); // bob isn't on 2b2t: can't listen
                b.mic(OPUS, 2, false);
                a.expectSilence(300); // ...or talk

                vc.online.add(bob); // bob gets through the queue
                Thread.sleep(1600);
                a.sees(bob, 5);
                b.sees(alice, 5);
                Thread.sleep(200);
                a.mic(OPUS, 3, false);
                Check.equal(3L, b.expectVoice(VoicePacket.PlayerSound.class).sequence(), "bob hears alice now");
                b.mic(OPUS, 4, false);
                Check.equal(4L, a.expectVoice(VoicePacket.PlayerSound.class).sequence(), "and alice hears bob");
            }
        }
    }

    public static void testLiveFeedLetsPlayersInWithinSeconds() throws Exception {
        UUID alice = OfflineAuthenticator.offlineUuid("alice");
        UUID bob = OfflineAuthenticator.offlineUuid("bob");
        try (FakeTwoBTwoTVc vc = new FakeTwoBTwoTVc();
             RelayServer relay = start(vc, "presence.poll_seconds", "3600")) { // only the startup poll
            vc.online.add(alice);
            vc.awaitFeedSubscriber();
            Thread.sleep(300);
            try (FakeClient a = onVoice(relay, "alice"); FakeClient b = onVoice(relay, "bob")) {
                a.sees(bob, 5);
                b.sees(alice, 5);
                Thread.sleep(200);
                a.mic(OPUS, 1, false);
                b.expectSilence(300);

                vc.push(bob, true, Instant.now());
                Thread.sleep(300);
                a.mic(OPUS, 2, false);
                Check.equal(2L, b.expectVoice(VoicePacket.PlayerSound.class).sequence(), "admitted by the feed");

                vc.push(bob, false, Instant.now()); // LEAVE
                Thread.sleep(300);
                a.mic(OPUS, 3, false);
                b.expectSilence(300);
            }
        }
    }

    public static void testFailsOpenWhenTwoBTwoTVcIsUnreachable() throws Exception {
        Properties p = baseProperties();
        p.setProperty("presence.enabled", "true");
        p.setProperty("presence.url", "http://127.0.0.1:9"); // nothing listens there
        try (RelayServer relay = RelayServer.start(RelayConfig.fromProperties(p), null);
             FakeClient a = onVoice(relay, "alice");
             FakeClient b = onVoice(relay, "bob")) {
            a.sees(b.uuid, 5);
            b.sees(a.uuid, 5);
            Thread.sleep(200);
            a.mic(OPUS, 1, false);
            Check.equal(1L, b.expectVoice(VoicePacket.PlayerSound.class).sequence(), "no data yet = not enforced");
        }
    }

    public static void testRequestsCarryNoPlayerData() throws Exception {
        UUID alice = OfflineAuthenticator.offlineUuid("alice");
        UUID bob = OfflineAuthenticator.offlineUuid("bob");
        try (FakeTwoBTwoTVc vc = new FakeTwoBTwoTVc();
             RelayServer relay = start(vc, "presence.poll_seconds", "1")) {
            vc.online.add(alice);
            try (FakeClient a = onVoice(relay, "alice"); FakeClient b = onVoice(relay, "bob")) {
                a.sees(bob, 5);
                b.sees(alice, 5);
                Thread.sleep(2500);
                a.mic(OPUS, 1, false);
            }
            Check.isTrue(vc.requests.size() >= 2, "polled: " + vc.requests);
            for (String request : vc.requests) {
                Check.isTrue(request.startsWith("GET /tablist ") || request.startsWith("GET /feed/connections "),
                        "only the two public endpoints, no query string: " + request);
                Check.isTrue(request.contains("user-agent=vcrelay"), "generic user agent: " + request);
                for (String leak : List.of("alice", "bob", alice.toString(), bob.toString(), alice.toString().replace("-", ""),
                        "cookie=", "authorization=")) {
                    Check.isTrue(!request.toLowerCase().contains(leak.toLowerCase()), "leaked " + leak + " in " + request);
                }
            }
        }
    }

    public static void testFeedEventsNewerThanASnapshotSurviveIt() {
        PresenceTracker tracker = new PresenceTracker(RelayConfig.fromProperties(presence("300")));
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        Instant t0 = Instant.parse("2026-12-16T05:00:00Z");
        tracker.applySnapshot(t0, List.of(a));
        Check.isTrue(tracker.allows(a) && !tracker.allows(b), "snapshot applied");
        tracker.applyEvent(b, true, t0.plusSeconds(10));
        Check.isTrue(tracker.allows(b), "feed JOIN admits at once");
        tracker.applySnapshot(t0.plusSeconds(5), List.of(a));
        Check.isTrue(tracker.allows(b), "an older snapshot doesn't undo the newer JOIN");
        tracker.applySnapshot(t0.plusSeconds(20), List.of(a)); // captured after: b has left again
        Check.isTrue(!tracker.allows(b), "a newer snapshot wins");
        tracker.applyEvent(a, false, t0.plusSeconds(21));
        Check.isTrue(!tracker.allows(a), "feed LEAVE removes at once");
    }

    public static void testGoesStaleAndFailsOpen() throws Exception {
        PresenceTracker tracker = new PresenceTracker(RelayConfig.fromProperties(presence("1")));
        UUID stranger = UUID.randomUUID();
        Check.isTrue(tracker.allows(stranger), "before any data: fail open");
        tracker.applySnapshot(Instant.now(), List.of(UUID.randomUUID()));
        Check.isTrue(!tracker.allows(stranger), "fresh data: enforced");
        Thread.sleep(1200);
        tracker.checkStale();
        Check.isTrue(tracker.allows(stranger), "data older than stale_after_seconds: fail open again");
        tracker.applySnapshot(Instant.now(), List.of());
        Check.isTrue(!tracker.allows(stranger), "recovers as soon as data is fresh");
    }

    public static void testOffByDefault() {
        PresenceTracker tracker = new PresenceTracker(RelayConfig.fromProperties(new Properties()));
        Check.isTrue(!tracker.enabled() && tracker.allows(UUID.randomUUID()), "presence.enabled defaults to false");
    }

    private static Properties presence(String staleAfter) {
        Properties p = new Properties();
        p.setProperty("presence.enabled", "true");
        p.setProperty("presence.stale_after_seconds", staleAfter);
        return p;
    }

    private static Properties baseProperties() {
        Properties p = new Properties();
        p.setProperty("control.bind", "127.0.0.1");
        p.setProperty("control.port", "0");
        p.setProperty("control.trust_proxy", "false");
        p.setProperty("voice.bind", "127.0.0.1");
        p.setProperty("voice.port", "0");
        p.setProperty("auth.mode", "insecure_offline");
        p.setProperty("limits.sessions_per_ip", "100");
        return p;
    }

    private static RelayServer start(FakeTwoBTwoTVc vc, String... overrides) throws IOException {
        Properties p = baseProperties();
        p.setProperty("presence.enabled", "true");
        p.setProperty("presence.url", vc.url());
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

    static final class FakeTwoBTwoTVc implements AutoCloseable {
        final Set<UUID> online = ConcurrentHashMap.newKeySet();
        final List<String> requests = new CopyOnWriteArrayList<>();
        private final List<OutputStream> subscribers = new CopyOnWriteArrayList<>();
        private final HttpServer http;

        FakeTwoBTwoTVc() throws IOException {
            http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.setExecutor(Executors.newCachedThreadPool());
            http.createContext("/", exchange -> {
                StringBuilder record = new StringBuilder(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " ");
                exchange.getRequestHeaders().forEach((k, v) -> record.append(k.toLowerCase()).append('=').append(String.join(",", v)).append(' '));
                requests.add(record.toString());
                String path = exchange.getRequestURI().getPath();
                if (path.equals("/tablist")) {
                    List<String> entries = new ArrayList<>();
                    for (UUID uuid : online) {
                        entries.add("{\"bot\":false,\"playerName\":\"p" + entries.size() + "\",\"prio\":false,\"uuid\":\"" + uuid + "\"}");
                    }
                    byte[] body = ("{\"count\":" + entries.size() + ",\"players\":[" + String.join(",", entries)
                            + "],\"time\":\"" + Instant.now() + "\",\"header\":\"\\u00a72b2t\"}").getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                    exchange.close();
                } else if (path.equals("/feed/connections")) {
                    exchange.getResponseHeaders().set("Content-Type", "text/event-stream");
                    exchange.sendResponseHeaders(200, 0);
                    OutputStream out = exchange.getResponseBody();
                    out.write(":ok\n\n".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    subscribers.add(out); // left open: events are pushed later
                } else {
                    exchange.sendResponseHeaders(404, -1);
                    exchange.close();
                }
            });
            http.start();
        }

        String url() {
            return "http://127.0.0.1:" + http.getAddress().getPort();
        }

        void awaitFeedSubscriber() throws InterruptedException {
            long deadline = System.currentTimeMillis() + 5000;
            while (subscribers.isEmpty() && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            Check.isTrue(!subscribers.isEmpty(), "relay subscribed to the live feed");
        }

        void push(UUID player, boolean join, Instant time) throws IOException {
            if (join) {
                online.add(player);
            } else {
                online.remove(player);
            }
            byte[] event = ("data: {\"connection\":\"" + (join ? "JOIN" : "LEAVE") + "\",\"playerName\":\"x\",\"playerUuid\":\""
                    + player + "\",\"time\":\"" + time + "\"}\n\n").getBytes(StandardCharsets.UTF_8);
            for (OutputStream out : subscribers) {
                out.write(event);
                out.flush();
            }
        }

        @Override
        public void close() {
            for (OutputStream out : subscribers) {
                try {
                    out.close();
                } catch (IOException ignored) {
                    // client already gone
                }
            }
            http.stop(0);
        }
    }
}
