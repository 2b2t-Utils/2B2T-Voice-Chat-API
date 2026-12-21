package vcrelay.shim;

import vcrelay.codec.ControlPayload;
import vcrelay.testkit.Check;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;

public final class E2eTests {
    private static final byte[] OPUS = "opus frame bytes".getBytes(StandardCharsets.UTF_8);

    private E2eTests() {
    }

    // players plus a relay that passes key traffic between players who see each other. honest unless told otherwise.
    static final class Net {
        final AtomicLong now = new AtomicLong(System.currentTimeMillis());
        final Map<UUID, Node> nodes = new LinkedHashMap<>();
        boolean honest = true;
        BiFunction<Node, ControlPayload.E2eEntry, byte[]> tamper = (from, entry) -> entry.blob();

        Node add(String name) {
            return add(name, FakeMojang.REAL);
        }

        Node add(String name, FakeMojang signer) {
            UUID uuid = UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8));
            Node node = new Node(name, uuid, this, signer);
            nodes.put(uuid, node);
            return node;
        }

        void tick() {
            for (Node node : nodes.values()) {
                List<ControlPayload.Seen> seen = new ArrayList<>();
                node.sees.forEach((uuid, band) -> seen.add(new ControlPayload.Seen(uuid, band)));
                node.e2e.onVisible(seen, 24f);
            }
            deliver();
        }

        void deliver() {
            for (int round = 0; round < 20; round++) {
                boolean any = false;
                for (Node node : List.copyOf(nodes.values())) {
                    List<ControlPayload.E2eEntry> batch;
                    while (!(batch = node.e2e.drain(1 << 20)).isEmpty()) {
                        any = true;
                        for (ControlPayload.E2eEntry entry : batch) {
                            Node target = nodes.get(entry.peer());
                            boolean mutual = target != null && node.sees.containsKey(target.uuid)
                                    && target.sees.containsKey(node.uuid);
                            byte[] blob = tamper.apply(node, entry);
                            if (target != null && blob != null && (mutual || !honest)) {
                                target.e2e.onMessage(node.uuid, blob);
                            }
                        }
                    }
                }
                if (!any) {
                    return;
                }
            }
        }

        // ticks long enough for any pending key change to take over
        void settle() {
            for (int i = 0; i < 8; i++) {
                advance(500);
                tick();
            }
        }

        void advance(long millis) {
            now.addAndGet(millis);
        }
    }

    static final class Node {
        final String name;
        final UUID uuid;
        final E2e e2e;
        final Map<UUID, Float> sees = new LinkedHashMap<>();
        final List<String> problems = new CopyOnWriteArrayList<>();
        long sequence;

        Node(String name, UUID uuid, Net net, FakeMojang signer) {
            this(name, uuid, net, FakeMojang.REAL.keys(uuid, signer));
        }

        Node(String name, UUID uuid, Net net, ProfileKeys keys) {
            this(name, uuid, net, keys, 0);
        }

        // a player whose PC clock is off by skewMillis
        Node(String name, UUID uuid, Net net, ProfileKeys keys, long skewMillis) {
            this.name = name;
            this.uuid = uuid;
            this.e2e = new E2e(keys, () -> net.now.get() + skewMillis, () -> { }, problems::add);
            e2e.start(uuid);
        }

        String debug(Net net) {
            return String.join("\n", e2e.debugLines(id -> {
                Node node = net.nodes.get(id);
                return node == null ? null : node.name;
            }));
        }

        void sees(Node other, float band) {
            sees.put(other.uuid, band);
        }

        void forget(Node other) {
            sees.remove(other.uuid);
        }

        Frame say(boolean whisper) {
            long seq = ++sequence;
            return new Frame(this, seq, whisper, e2e.seal(seq, whisper, OPUS));
        }

        byte[] hear(Frame frame) {
            return e2e.open(frame.from.uuid, frame.sequence, frame.whisper, frame.data);
        }
    }

    record Frame(Node from, long sequence, boolean whisper, byte[] data) {
    }

    private static void near(Node a, Node b, float band) {
        a.sees(b, band);
        b.sees(a, band);
    }

    public static void testNearbyPlayersHearEachOther() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        Check.bytes(OPUS, bob.hear(alice.say(false)), "bob hears alice");
        Check.bytes(OPUS, alice.hear(bob.say(false)), "alice hears bob");
        Check.equal(List.of(), alice.problems, "no problems");
    }

    public static void testTheRelayOnlyEverSeesCiphertext() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        Frame frame = alice.say(false);
        Check.isTrue(!contains(frame.data(), OPUS), "the opus bytes never appear in what the relay forwards");
    }

    public static void testSomeoneOutsideTheSpeakersRangeNeverGetsTheKey() {
        Net net = new Net();
        net.honest = false; // a relay that forwards everything to everyone
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        Node carol = net.add("carol");
        near(alice, bob, 48);
        carol.sees(alice, 10); // carol claims alice is right there; alice's client doesn't have carol
        net.settle();
        for (int i = 0; i < 5; i++) {
            Frame frame = alice.say(false);
            Check.bytes(OPUS, bob.hear(frame), "bob hears");
            Check.isTrue(carol.hear(frame) == null, "carol can't, even when the relay hands her every frame");
            net.settle();
        }
    }

    public static void testWhispersOnlyReachTheWhisperBand() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        Node carol = net.add("carol");
        near(alice, bob, 24);
        near(alice, carol, 48);
        net.settle();
        Frame whisper = alice.say(true);
        Check.bytes(OPUS, bob.hear(whisper), "bob is within whisper range");
        Check.isTrue(carol.hear(whisper) == null, "carol isn't");
        Check.bytes(OPUS, carol.hear(alice.say(false)), "carol still hears normal voice");
    }

    public static void testWalkingAwayLocksYouOut() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        Node carol = net.add("carol");
        near(alice, bob, 48);
        near(alice, carol, 48);
        net.settle();
        Check.bytes(OPUS, bob.hear(alice.say(false)), "bob hears while near");
        alice.forget(bob);
        bob.forget(alice);
        net.settle();
        Frame later = alice.say(false);
        Check.isTrue(bob.hear(later) == null, "bob walked off: a relay forwarding to him anyway gives him nothing");
        Check.bytes(OPUS, carol.hear(later), "carol is still near");
    }

    public static void testNewcomersCantReadWhatWasSaidBefore() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        Node carol = net.add("carol");
        near(alice, bob, 48);
        net.settle();
        Frame before = alice.say(false);
        Check.bytes(OPUS, bob.hear(before), "bob hears");
        near(alice, carol, 48);
        net.settle();
        Check.isTrue(carol.hear(before) == null, "audio from before carol arrived stays closed to her");
        Check.bytes(OPUS, carol.hear(alice.say(false)), "she hears from now on");
    }

    public static void testRelayCantRelabelReplayOrTamper() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        Node carol = net.add("carol");
        near(alice, bob, 24);
        near(carol, bob, 24);
        net.settle();
        Frame frame = alice.say(false);
        Check.isTrue(bob.e2e.open(carol.uuid, frame.sequence(), false, frame.data()) == null, "relabelled as carol");
        Check.isTrue(bob.e2e.open(alice.uuid, frame.sequence() + 1, false, frame.data()) == null, "sequence changed");
        Check.isTrue(bob.e2e.open(alice.uuid, frame.sequence(), true, frame.data()) == null, "turned into a whisper");
        byte[] flipped = frame.data().clone();
        flipped[flipped.length - 1] ^= 1;
        Check.isTrue(bob.e2e.open(alice.uuid, frame.sequence(), false, flipped) == null, "a flipped bit");
        Check.bytes(OPUS, bob.hear(frame), "the real frame");
        Check.isTrue(bob.hear(frame) == null, "the same frame again");
        Frame whisper = alice.say(true);
        Check.isTrue(bob.e2e.open(alice.uuid, whisper.sequence(), false, whisper.data()) == null, "whisper made loud");
    }

    public static void testIdentitiesNotSignedByMojangAreIgnored() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node mallory = net.add("mallory", new FakeMojang()); // her chat key isn't signed by the real Mojang
        near(alice, mallory, 10);
        net.settle();
        Check.isTrue(!alice.e2e.trusts(mallory.uuid), "alice ignores an identity Mojang didn't sign");
        Check.isTrue(alice.hear(mallory.say(false)) == null, "so she takes no keys from it");
        Check.isTrue(mallory.hear(alice.say(false)) == null, "and never seals a key to it");
    }

    public static void testRelayCantSwapInItsOwnKey() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        Node carol = net.add("carol");
        near(alice, bob, 48);
        near(bob, carol, 48);
        net.tamper = (from, entry) -> {
            if (from == alice && entry.blob()[0] == E2e.TYPE_IDENT) {
                byte[] blob = entry.blob().clone();
                blob[20] ^= 1; // inside alice's X25519 key
                carol.e2e.onMessage(bob.uuid, entry.blob()); // alice's real identity, passed off as bob's
                return blob;
            }
            boolean bobToCarol = from == bob && entry.peer().equals(carol.uuid) && entry.blob()[0] == E2e.TYPE_IDENT;
            return bobToCarol ? null : entry.blob();
        };
        net.settle();
        Check.isTrue(!bob.e2e.trusts(alice.uuid), "a tampered identity is refused");
        Check.isTrue(bob.hear(alice.say(false)) == null, "so nobody can hand bob a key the relay could read");
        Check.isTrue(!carol.e2e.trusts(bob.uuid), "an identity only counts for the player it names");
        net.tamper = (from, entry) -> entry.blob();
        net.settle();
        Check.bytes(OPUS, bob.hear(alice.say(false)), "once the relay stops, it heals on its own");
        Check.isTrue(carol.e2e.trusts(bob.uuid), "and carol learns bob's real identity");
    }

    public static void testLostKeyTrafficHealsItself() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.tamper = (from, entry) -> null;
        net.settle();
        Check.isTrue(bob.hear(alice.say(false)) == null, "nothing got through");
        net.tamper = (from, entry) -> entry.blob();
        net.deliver(); // bob's request for the key
        net.settle();
        Check.bytes(OPUS, bob.hear(alice.say(false)), "bob asked again and got the key");
    }

    public static void testFrameSizesDontGiveSpeechAway() {
        Net net = new Net();
        Node alice = net.add("alice");
        byte[] small = alice.e2e.seal(1, false, new byte[7]);
        byte[] bigger = alice.e2e.seal(2, false, new byte[55]);
        Check.equal(small.length, bigger.length, "short and long opus frames seal to the same size");
        Check.isTrue(alice.e2e.seal(3, false, new byte[2000]) == null, "a frame too big to seal is dropped, not sent bare");
    }

    public static void testMicRestartStartsAFreshKeyPeriod() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        alice.sequence = 500;
        Check.bytes(OPUS, bob.hear(alice.say(false)), "mid-stream");
        alice.sequence = 0; // the mic restarted
        alice.say(false);
        net.deliver();
        net.settle();
        Check.bytes(OPUS, bob.hear(alice.say(false)), "low sequence numbers work again under the new key");
    }

    public static void testKeysAreReplacedEveryTenMinutes() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        byte[] first = alice.say(false).data();
        net.advance(E2e.MAX_KEY_AGE_MS);
        net.settle();
        Frame later = alice.say(false);
        Check.isTrue(!java.util.Arrays.equals(first, 2, 6, later.data(), 2, 6), "a new key period");
        Check.bytes(OPUS, bob.hear(later), "bob got the new key in time");
    }

    public static void testTheChatKeyOnlyEverSignsTheLabelledStatement() {
        Net net = new Net();
        UUID aliceId = UUID.nameUUIDFromBytes("alice".getBytes(StandardCharsets.UTF_8));
        ProfileKeys game = FakeMojang.REAL.keys(aliceId);
        List<byte[]> signed = new CopyOnWriteArrayList<>();
        Node alice = new Node("alice", aliceId, net, new ProfileKeys() {
            @Override
            public Own own() throws Exception {
                Own own = game.own();
                return new Own(own.expiresAtMillis(), own.publicKey(), own.mojangSignature(), (player, voiceKey, until) -> {
                    Check.equal(aliceId, player, "only ever for the logged-in account");
                    signed.add(ProfileKeys.identityStatement(player, voiceKey, until));
                    return own.signer().signIdentity(player, voiceKey, until);
                });
            }

            @Override
            public boolean verify(UUID player, long expiresAtMillis, byte[] publicKey, byte[] mojangSignature) {
                return game.verify(player, expiresAtMillis, publicKey, mojangSignature);
            }
        });
        net.nodes.put(aliceId, alice);
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        Check.bytes(OPUS, bob.hear(alice.say(false)), "bob trusts the identity the game signed");
        Check.isTrue(!signed.isEmpty(), "the game signed alice's identity");
        byte[] label = "vcrelay-e2e-v1 identity".getBytes(StandardCharsets.US_ASCII);
        for (byte[] statement : signed) {
            Check.isTrue(java.util.Arrays.equals(statement, 0, label.length, label, 0, label.length), "it starts with the label");
            Check.isTrue(statement[0] != 0, "it can't pass for a signed chat message, which starts with the int 1");
        }
    }

    // a chat key that turns up later, like after the 2b2t queue, or one that's blocked, until `on` is set
    static final class LateKeys implements ProfileKeys {
        final ProfileKeys real;
        final String hint;
        volatile boolean on;

        LateKeys(UUID player, String hint) {
            this.real = FakeMojang.REAL.keys(player);
            this.hint = hint;
        }

        @Override
        public Own own() throws Exception {
            return on ? real.own() : null;
        }

        @Override
        public boolean verify(UUID player, long expiresAtMillis, byte[] publicKey, byte[] mojangSignature) {
            return real.verify(player, expiresAtMillis, publicKey, mojangSignature);
        }

        @Override
        public String missingKeyHint() {
            return hint;
        }
    }

    private static Node add(Net net, String name, java.util.function.Function<UUID, ProfileKeys> keys, long skew) {
        UUID uuid = UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8));
        Node node = new Node(name, uuid, net, keys.apply(uuid), skew);
        net.nodes.put(uuid, node);
        return node;
    }

    public static void testAChatKeyThatTurnsUpLaterIsPickedUp() {
        Net net = new Net();
        LateKeys[] keys = new LateKeys[1];
        Node alice = add(net, "alice", id -> keys[0] = new LateKeys(id, null), 0);
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        Check.equal(List.of(E2e.NO_CHAT_KEY), alice.problems, "alice is told, once");
        Check.isTrue(bob.hear(alice.say(false)) == null, "nobody hears alice without her identity");
        Check.isTrue(alice.debug(net).contains("you: NO identity"), "the readout says so: " + alice.debug(net));
        keys[0].on = true; // the queue is over
        net.advance(E2e.IDENTITY_RETRY_MS);
        net.settle();
        Check.equal(List.of(E2e.NO_CHAT_KEY, E2e.E2E_READY), alice.problems, "and told when it works");
        Check.bytes(OPUS, bob.hear(alice.say(false)), "bob hears alice");
        Check.bytes(OPUS, alice.hear(bob.say(false)), "alice hears bob");
    }

    public static void testNoChatReportsIsNamed() {
        Net net = new Net();
        String hint = "No Chat Reports is installed and keeps the game from having a chat key";
        Node alice = add(net, "alice", id -> new LateKeys(id, hint), 0);
        Check.equal(List.of(E2e.NO_CHAT_KEY + ". " + hint), alice.problems, "the warning names the mod");
        Check.isTrue(alice.debug(net).contains("why: " + hint), "so does the readout: " + alice.debug(net));
    }

    public static void testTheNoChatKeyWarningComesBack() {
        Net net = new Net();
        Node alice = add(net, "alice", id -> new LateKeys(id, null), 0);
        for (int i = 0; i < 20; i++) {
            net.advance(E2e.PROBLEM_REPEAT_MS / 10);
            net.tick();
        }
        Check.isTrue(alice.problems.size() >= 2 && alice.problems.size() <= 3, "repeated every few minutes, not spammed: "
                + alice.problems.size());
    }

    public static void testTheReadoutNamesAClockThatsADayOff() {
        Net net = new Net();
        Node alice = add(net, "alice", FakeMojang.REAL::keys, -TimeUnit.HOURS.toMillis(30));
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        String debug = bob.debug(net);
        Check.isTrue(debug.contains("alice: in voice range, identity REJECTED") && debug.contains("clocks is probably wrong"),
                "bob's readout blames a clock: " + debug);
        Check.isTrue(bob.hear(alice.say(false)) == null, "and alice isn't heard");
    }

    public static void testTheReadoutCatchesAGameThatCantCheckMojang() {
        Net net = new Net();
        Node alice = add(net, "alice", id -> new ProfileKeys() {
            final ProfileKeys real = FakeMojang.REAL.keys(id);

            @Override
            public Own own() throws Exception {
                return real.own();
            }

            @Override
            public boolean verify(UUID player, long expiresAtMillis, byte[] publicKey, byte[] mojangSignature) {
                return false;
            }
        }, 0);
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        String debug = alice.debug(net);
        Check.isTrue(debug.contains("Mojang check of your own chat key: FAILED"), "the self-check fails: " + debug);
        Check.isTrue(debug.contains("bob: in voice range, identity REJECTED") && debug.contains("isn't signed by Mojang"),
                "and bob's identity is turned down: " + debug);
    }

    public static void testTheReadoutOfAWorkingPair() {
        Net net = new Net();
        Node alice = net.add("alice");
        Node bob = net.add("bob");
        near(alice, bob, 48);
        net.settle();
        Check.bytes(OPUS, bob.hear(alice.say(false)), "bob hears alice");
        String debug = bob.debug(net);
        Check.isTrue(debug.contains("you: identity ok") && debug.contains("Mojang check of your own chat key: passed")
                && debug.contains("alice: in voice range, identity ok") && debug.contains("their voice key: held, yours: sent")
                && debug.contains("heard 1"), "all good: " + debug);
    }

    public static void testNoChatKeyIsReported() {
        Net net = new Net();
        Node alice = new Node("alice", UUID.randomUUID(), net, new ProfileKeys() {
            @Override
            public Own own() {
                return null;
            }

            @Override
            public boolean verify(UUID player, long expiresAtMillis, byte[] publicKey, byte[] mojangSignature) {
                return false;
            }
        });
        Check.equal(List.of(E2e.NO_CHAT_KEY), alice.problems, "the player is told why nobody hears them");
        Check.isTrue(!alice.e2e.hasIdentity(), "no identity");
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
