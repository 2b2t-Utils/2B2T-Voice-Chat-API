package vcrelay.shim;

import vcrelay.codec.Buf;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.SvcConstants;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

// End-to-end voice. Each frame is sealed with the speaker's own key before it leaves the game, so the relay only
// forwards ciphertext. Only the speaker's client decides who gets that key: the players it renders within range.
// Identities are X25519 keys signed with the account's Mojang chat key, so the relay can't slip in a key of its own.
public final class E2e {
    public static final int VOICE = 0;
    public static final int WHISPER = 1;

    static final int TYPE_IDENT = 1;
    static final int TYPE_KEY = 2;
    static final int TYPE_NEED_KEY = 3;
    static final int VERSION = 1;
    static final byte FRAME_MAGIC = (byte) 0xE2;
    static final int NONCE_BYTES = 12;
    static final int TAG_BYTES = 16;
    static final int KEY_BYTES = 32;
    static final int HEADER_BYTES = 1 + 1 + 4 + NONCE_BYTES;
    static final int PAD_TO = 64;
    static final int MAX_SEALED = SvcConstants.MAX_OPUS_PAYLOAD;
    static final int MAX_KEY_FIELD = 1024;
    static final long ROTATE_GAP_MS = 2000;
    static final long KEY_LEAD_MS = 500;
    static final long MAX_KEY_AGE_MS = TimeUnit.MINUTES.toMillis(10);
    static final long NEED_KEY_GAP_MS = 2000;
    static final long ANSWER_GAP_MS = 1000;
    static final long IDENT_RESEND_MS = 3000;
    static final long IDENTITY_LIFETIME_MS = TimeUnit.HOURS.toMillis(24);
    static final long IDENTITY_RENEW_MS = TimeUnit.MINUTES.toMillis(10);
    static final long IDENTITY_RETRY_MS = 30_000;
    static final long PEER_IDLE_MS = TimeUnit.MINUTES.toMillis(2);
    static final int KEEP_EPOCHS = 4;
    static final int MAX_PEERS = 2048;
    static final int MAX_OUTBOX = 4096;
    static final String NO_CHAT_KEY = "end-to-end voice needs your account's Mojang chat key and the game has none "
            + "right now, so nobody can hear you; it keeps trying";
    static final String E2E_READY = "end-to-end voice is on";
    static final long PROBLEM_REPEAT_MS = TimeUnit.MINUTES.toMillis(5);
    static final long CLOCK_SLACK_MS = TimeUnit.MINUTES.toMillis(5);
    static final int MAX_DIAGS = 256;

    private static final byte[] X25519_X509 = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00};
    private static final byte[] SALT = ascii("vcrelay-e2e-v1");
    private static final byte[] LABEL_PAIR = ascii("pair");
    private static final byte[] LABEL_KEY = ascii("vcrelay-e2e-v1 key");
    private static final byte[] LABEL_AUDIO = ascii("vcrelay-e2e-v1 audio");
    private static final ThreadLocal<Cipher> GCM = ThreadLocal.withInitial(() -> {
        try {
            return Cipher.getInstance("AES/GCM/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES/GCM unavailable", e);
        }
    });

    private record Identity(KeyPair pair, byte[] publicRaw, byte[] blob, long expiresAt) {
    }

    private static final class Received {
        final SecretKeySpec key;
        final Window window = new Window();

        Received(SecretKeySpec key) {
            this.key = key;
        }
    }

    private static final class Peer {
        final UUID uuid;
        byte[] identBlob;
        PublicKey publicKey;
        byte[] publicRaw;
        long identExpiresAt;
        SecretKeySpec pairKey;
        boolean inVoice;
        boolean inWhisper;
        boolean identSent;
        long identSentAt;
        final int[] sentEpoch = {Integer.MIN_VALUE, Integer.MIN_VALUE};
        final int[] floorEpoch = {Integer.MIN_VALUE, Integer.MIN_VALUE};
        final Map<Long, Received> received = new HashMap<>();
        long needKeyAt = Long.MIN_VALUE / 2;
        long answeredAt = Long.MIN_VALUE / 2;
        long touchedAt;

        Peer(UUID uuid, long now) {
            this.uuid = uuid;
            this.touchedAt = now;
        }
    }

    // what the debug readout knows about one player; none of it changes how voice behaves
    private static final class Diag {
        int identsAccepted;
        int identsRejected;
        String rejection;
        long rejectedAt;
        long keysReceived;
        long keysUnusable;
        long needKeysReceived;
        long opened;
        long noKey;
        long badFrames;
        long replayed;
        long lastOpenedAt;
    }

    private static final class Slot {
        final int id;
        int epoch;
        byte[] key;
        SecretKeySpec spec;
        long createdAt;
        long lastSequence = -1;
        int nextEpoch;
        byte[] nextKey;
        SecretKeySpec nextSpec;
        long activateAt;
        long rotatedAt = Long.MIN_VALUE / 2;
        boolean dirty;
        Set<UUID> members = Set.of();

        Slot(int id) {
            this.id = id;
        }
    }

    static final class Window {
        private long highest = -1;
        private long seen;

        boolean accept(long seq) {
            if (seq < 0) {
                return false;
            }
            if (seq > highest) {
                long shift = seq - highest;
                seen = shift >= 64 ? 0 : seen << shift;
                seen |= 1;
                highest = seq;
                return true;
            }
            long age = highest - seq;
            if (age >= 64) {
                return false;
            }
            long bit = 1L << age;
            if ((seen & bit) != 0) {
                return false;
            }
            seen |= bit;
            return true;
        }
    }

    private final ProfileKeys profileKeys;
    private final LongSupplier clock;
    private final Runnable wake;
    private final Consumer<String> problem;
    private final SecureRandom random = new SecureRandom();
    private final Map<UUID, Peer> peers = new HashMap<>();
    private final Slot[] slots = {new Slot(VOICE), new Slot(WHISPER)};
    private final ArrayDeque<ControlPayload.E2eEntry> outbox = new ArrayDeque<>();
    private final RelayLink.TokenBucket verifyLimit = new RelayLink.TokenBucket(50, 100);
    private UUID self;
    private Identity identity;
    private long identityRetryAt = Long.MIN_VALUE / 2;
    private boolean problemReported;
    private long problemReportedAt;
    private String ownProblem;
    private Boolean ownKeyPassesMojangCheck;
    private long ownKeyExpiresAt;
    private long sealedFrames;
    private long identsOverBudget;
    private final Map<UUID, Diag> diags = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<UUID, Diag> eldest) {
            return size() > MAX_DIAGS;
        }
    };

    public E2e(ProfileKeys profileKeys, LongSupplier clock, Runnable wake, Consumer<String> problem) {
        this.profileKeys = profileKeys;
        this.clock = clock;
        this.wake = wake;
        this.problem = problem;
        long now = clock.getAsLong();
        for (Slot slot : slots) {
            slot.epoch = random.nextInt(1 << 30);
            freshKey(slot, now);
        }
    }

    public synchronized boolean hasIdentity() {
        return identity != null;
    }

    synchronized boolean trusts(UUID player) {
        Peer peer = peers.get(player);
        return peer != null && peer.identBlob != null;
    }

    // after every relay login. A new relay connection may have lost what was in flight, so everyone gets it again.
    void start(UUID player) {
        Prepared prepared = needsIdentity(player) ? prepare(player) : null;
        synchronized (this) {
            if (!player.equals(self)) {
                self = player;
                identity = null;
                peers.clear();
                outbox.clear();
                long now = clock.getAsLong();
                for (Slot slot : slots) {
                    rotateNow(slot, now);
                }
            }
            for (Peer peer : peers.values()) {
                forgetSent(peer);
            }
            install(prepared, clock.getAsLong());
        }
    }

    synchronized void relayLost() {
        outbox.clear();
    }

    // a new SVC connection: its sequence numbers start over, so every replay window has to as well
    synchronized void newVoiceSession() {
        long now = clock.getAsLong();
        for (Slot slot : slots) {
            rotateNow(slot, now);
        }
    }

    // called right after each visibility report, with the same banded list
    void onVisible(List<ControlPayload.Seen> banded, float whisperBand) {
        UUID me = currentPlayer();
        Prepared prepared = me != null && needsIdentity(me) ? prepare(me) : null;
        synchronized (this) {
            if (self == null) {
                return;
            }
            long now = clock.getAsLong();
            install(prepared, now);
            for (Peer peer : peers.values()) {
                peer.inVoice = false;
                peer.inWhisper = false;
            }
            for (ControlPayload.Seen seen : banded) {
                if (seen.player().equals(self)) {
                    continue;
                }
                Peer peer = peer(seen.player(), now);
                if (peer != null) {
                    peer.inVoice = true;
                    peer.inWhisper = seen.distance() <= whisperBand;
                    peer.touchedAt = now;
                }
            }
            for (Slot slot : slots) {
                activateIfDue(slot, now);
                Set<UUID> eligible = new HashSet<>();
                for (Peer peer : peers.values()) {
                    if (slot.id == WHISPER ? peer.inWhisper : peer.inVoice) {
                        eligible.add(peer.uuid);
                    }
                }
                if (!eligible.equals(slot.members)) {
                    slot.dirty = true; // joins too: a newcomer mustn't get a key that older audio was sealed with
                }
                slot.members = eligible;
                boolean stale = now - slot.createdAt >= MAX_KEY_AGE_MS;
                if (slot.nextKey == null && (stale || (slot.dirty && now - slot.rotatedAt >= ROTATE_GAP_MS))) {
                    announceNext(slot, now);
                }
            }
            for (Peer peer : peers.values()) {
                if (peer.inVoice) {
                    share(peer, now);
                }
            }
            prune(now);
        }
    }

    void onMessage(UUID from, byte[] blob) {
        if (blob.length < 2 || blob[1] != VERSION) {
            return;
        }
        boolean ident = blob[0] == TYPE_IDENT;
        synchronized (this) {
            if (self == null || from.equals(self)) {
                return;
            }
            if (ident && !verifyLimit.tryAcquire()) {
                identsOverBudget++;
                return;
            }
            long now = clock.getAsLong();
            try {
                switch (blob[0]) {
                    case TYPE_IDENT -> onIdent(from, blob, now);
                    case TYPE_KEY -> onKey(from, blob, now);
                    case TYPE_NEED_KEY -> onNeedKey(from, now);
                    default -> {
                    }
                }
            } catch (GeneralSecurityException | RuntimeException e) {
                // hostile or garbled: dropped
                if (ident) {
                    reject(from, now, "their identity couldn't be read (" + describe(e) + ")");
                } else if (blob[0] == TYPE_KEY) {
                    diag(from).keysUnusable++;
                }
            }
        }
    }

    // the speaker's side: opus in, sealed bytes out (null = don't send)
    public synchronized byte[] seal(long sequence, boolean whisper, byte[] opus) {
        if (self == null) {
            return null;
        }
        long now = clock.getAsLong();
        Slot slot = slots[whisper ? WHISPER : VOICE];
        activateIfDue(slot, now);
        if (sequence <= slot.lastSequence) {
            rotateNow(slot, now);
        }
        int limit = MAX_SEALED - HEADER_BYTES - TAG_BYTES;
        int plainLength = Math.min(roundUp(2 + opus.length, PAD_TO), limit);
        if (2 + opus.length > plainLength) {
            return null;
        }
        slot.lastSequence = sequence;
        byte[] plain = new byte[plainLength];
        plain[0] = (byte) (opus.length >>> 8);
        plain[1] = (byte) opus.length;
        System.arraycopy(opus, 0, plain, 2, opus.length);
        byte[] nonce = randomBytes(NONCE_BYTES);
        try {
            byte[] sealed = gcm(Cipher.ENCRYPT_MODE, slot.spec, nonce, audioAad(self, sequence, slot.id, slot.epoch),
                    plain, 0, plain.length);
            sealedFrames++;
            return new Buf(HEADER_BYTES + sealed.length).writeByte(FRAME_MAGIC).writeByte(slot.id).writeInt(slot.epoch)
                    .writeBytes(nonce).writeBytes(sealed).toByteArray();
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    // the listener's side: sealed bytes in, opus out (null = drop it)
    public synchronized byte[] open(UUID sender, long sequence, boolean whisper, byte[] data) {
        if (self == null) {
            return null;
        }
        if (data.length < HEADER_BYTES + TAG_BYTES + 2 || data[0] != FRAME_MAGIC) {
            diag(sender).badFrames++;
            return null;
        }
        int slot = data[1];
        if ((slot != VOICE && slot != WHISPER) || (slot == WHISPER) != whisper) {
            diag(sender).badFrames++;
            return null;
        }
        int epoch = ((data[2] & 0xFF) << 24) | ((data[3] & 0xFF) << 16) | ((data[4] & 0xFF) << 8) | (data[5] & 0xFF);
        long now = clock.getAsLong();
        Peer peer = peers.get(sender);
        Received key = peer == null ? null : peer.received.get(receivedId(slot, epoch));
        Diag diag = diag(sender);
        if (key == null) {
            diag.noKey++;
            askForKey(sender, peer, now);
            return null;
        }
        byte[] plain;
        try {
            plain = gcm(Cipher.DECRYPT_MODE, key.key, Arrays.copyOfRange(data, 6, HEADER_BYTES),
                    audioAad(sender, sequence, slot, epoch), data, HEADER_BYTES, data.length - HEADER_BYTES);
        } catch (GeneralSecurityException e) {
            diag.badFrames++;
            return null;
        }
        if (!key.window.accept(sequence)) {
            diag.replayed++;
            return null;
        }
        int length = ((plain[0] & 0xFF) << 8) | (plain[1] & 0xFF);
        if (length > plain.length - 2) {
            diag.badFrames++;
            return null;
        }
        peer.touchedAt = now;
        diag.opened++;
        diag.lastOpenedAt = now;
        return Arrays.copyOfRange(plain, 2, 2 + length);
    }

    synchronized List<ControlPayload.E2eEntry> drain(int maxBytes) {
        List<ControlPayload.E2eEntry> batch = new ArrayList<>();
        int bytes = 0;
        while (!outbox.isEmpty() && batch.size() < ControlPayload.E2E_MAX_ENTRIES) {
            int size = outbox.peekFirst().blob().length + 24;
            if (!batch.isEmpty() && bytes + size > maxBytes) {
                break;
            }
            batch.add(outbox.pollFirst());
            bytes += size;
        }
        return batch;
    }

    synchronized boolean pending() {
        return !outbox.isEmpty();
    }

    private void onIdent(UUID from, byte[] blob, long now) throws GeneralSecurityException {
        Peer known = peers.get(from);
        if (known != null && Arrays.equals(known.identBlob, blob)) {
            known.touchedAt = now;
            return;
        }
        Buf buf = Buf.wrap(blob);
        buf.readByte();
        buf.readByte();
        UUID player = buf.readUuid();
        byte[] publicRaw = buf.readBytes(32);
        long expiresAt = buf.readLong();
        long mojangExpiresAt = buf.readLong();
        byte[] mojangKey = buf.readByteArray(MAX_KEY_FIELD);
        byte[] mojangSignature = buf.readByteArray(MAX_KEY_FIELD);
        byte[] signature = buf.readByteArray(MAX_KEY_FIELD);
        if (buf.isReadable() || !player.equals(from)) {
            reject(from, now, buf.isReadable() ? "their identity has extra bytes" : "their identity names another player");
            return;
        }
        if (expiresAt <= now) {
            reject(from, now, "their identity ran out " + span(now - expiresAt) + " ago by this PC's clock: one of your "
                    + "two clocks is probably wrong");
            return;
        }
        if (expiresAt > mojangExpiresAt) {
            reject(from, now, "their identity outlives their chat key");
            return;
        }
        if (known != null && known.identBlob != null && expiresAt < known.identExpiresAt) {
            reject(from, now, "an older identity than the one already held (a replay)");
            return; // an older identity replayed by the relay
        }
        if (!profileKeys.verify(player, mojangExpiresAt, mojangKey, mojangSignature)) {
            reject(from, now, "their chat key isn't signed by Mojang, or this game can't check Mojang's signatures (see "
                    + "the check of your own key)");
            return;
        }
        PublicKey rsa = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(mojangKey));
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(rsa);
        verifier.update(ProfileKeys.identityStatement(player, publicRaw, expiresAt));
        if (!verifier.verify(signature)) {
            reject(from, now, "their identity's signature doesn't match their chat key");
            return;
        }
        PublicKey publicKey = x25519(publicRaw);
        Peer peer = peer(from, now);
        if (peer == null) {
            reject(from, now, "too many players to keep track of");
            return;
        }
        diag(from).identsAccepted++;
        peer.identBlob = blob;
        peer.publicKey = publicKey;
        peer.publicRaw = publicRaw;
        peer.identExpiresAt = expiresAt;
        peer.pairKey = null;
        peer.received.clear();
        Arrays.fill(peer.floorEpoch, Integer.MIN_VALUE);
        forgetSent(peer); // a new identity means a restarted client, which has none of ours
        peer.touchedAt = now;
        if (peer.inVoice) {
            share(peer, now);
        }
    }

    private void onKey(UUID from, byte[] blob, long now) throws GeneralSecurityException {
        Peer peer = peers.get(from);
        if (peer == null || peer.identBlob == null || peer.identExpiresAt <= now) {
            diag(from).keysUnusable++;
            return;
        }
        SecretKeySpec pair = pairKey(peer);
        if (pair == null) {
            diag(from).keysUnusable++;
            return;
        }
        Buf buf = Buf.wrap(blob);
        buf.readByte();
        buf.readByte();
        int slot = buf.readUnsignedByte();
        int epoch = buf.readInt();
        byte[] nonce = buf.readBytes(NONCE_BYTES);
        byte[] sealed = buf.readRemaining();
        if (slot != VOICE && slot != WHISPER) {
            return;
        }
        byte[] key = gcm(Cipher.DECRYPT_MODE, pair, nonce, keyAad(slot, epoch, from, self), sealed, 0, sealed.length);
        if (key.length != KEY_BYTES || epoch < peer.floorEpoch[slot]) {
            return; // an old key replayed by the relay would bring a spent replay window back
        }
        long id = receivedId(slot, epoch);
        if (peer.received.containsKey(id)) {
            return;
        }
        peer.received.put(id, new Received(new SecretKeySpec(key, "AES")));
        peer.touchedAt = now;
        diag(from).keysReceived++;
        List<Integer> epochs = new ArrayList<>();
        for (long held : peer.received.keySet()) {
            if ((int) (held >>> 32) == slot) {
                epochs.add((int) held);
            }
        }
        if (epochs.size() > KEEP_EPOCHS) {
            epochs.sort(null);
            for (int i = 0; i < epochs.size() - KEEP_EPOCHS; i++) {
                peer.received.remove(receivedId(slot, epochs.get(i)));
            }
            peer.floorEpoch[slot] = epochs.get(epochs.size() - KEEP_EPOCHS);
        }
    }

    private void onNeedKey(UUID from, long now) {
        diag(from).needKeysReceived++;
        Peer peer = peers.get(from);
        if (peer == null || now - peer.answeredAt < ANSWER_GAP_MS) {
            return;
        }
        peer.answeredAt = now;
        forgetSent(peer);
        if (peer.inVoice) {
            share(peer, now);
        }
    }

    private void askForKey(UUID sender, Peer peer, long now) {
        if (peer == null) {
            peer = peer(sender, now);
        }
        if (peer == null || now - peer.needKeyAt < NEED_KEY_GAP_MS) {
            return;
        }
        peer.needKeyAt = now;
        if (identity != null) {
            queue(sender, identity.blob()); // they may be missing ours, and can't seal a key to us without it
            peer.identSent = true;
            peer.identSentAt = now;
        }
        queue(sender, new byte[]{TYPE_NEED_KEY, VERSION});
    }

    private void share(Peer peer, long now) {
        if (identity == null) {
            return;
        }
        if (!peer.identSent || (peer.identBlob == null && now - peer.identSentAt >= IDENT_RESEND_MS)) {
            boolean again = peer.identSent;
            queue(peer.uuid, identity.blob());
            peer.identSent = true;
            peer.identSentAt = now;
            if (again) {
                queue(peer.uuid, new byte[]{TYPE_NEED_KEY, VERSION}); // still nothing from them: ask, they answer with theirs
            }
        }
        if (peer.identBlob == null || peer.identExpiresAt <= now) {
            return;
        }
        SecretKeySpec pair;
        try {
            pair = pairKey(peer);
        } catch (GeneralSecurityException e) {
            return;
        }
        if (pair == null) {
            return;
        }
        for (Slot slot : slots) {
            if (!slot.members.contains(peer.uuid)) {
                continue;
            }
            // while a new key is announced, newcomers only get that one
            if (slot.nextKey == null && peer.sentEpoch[slot.id] < slot.epoch) {
                sendKey(peer, pair, slot.id, slot.epoch, slot.key);
            }
            if (slot.nextKey != null && peer.sentEpoch[slot.id] < slot.nextEpoch) {
                sendKey(peer, pair, slot.id, slot.nextEpoch, slot.nextKey);
            }
        }
    }

    private void sendKey(Peer peer, SecretKeySpec pair, int slot, int epoch, byte[] key) {
        byte[] nonce = randomBytes(NONCE_BYTES);
        byte[] sealed;
        try {
            sealed = gcm(Cipher.ENCRYPT_MODE, pair, nonce, keyAad(slot, epoch, self, peer.uuid), key, 0, key.length);
        } catch (GeneralSecurityException e) {
            return;
        }
        queue(peer.uuid, new Buf(8 + NONCE_BYTES + sealed.length).writeByte(TYPE_KEY).writeByte(VERSION).writeByte(slot)
                .writeInt(epoch).writeBytes(nonce).writeBytes(sealed).toByteArray());
        peer.sentEpoch[slot] = epoch;
    }

    private void announceNext(Slot slot, long now) {
        slot.nextEpoch = Math.max(slot.epoch, slot.nextEpoch) + 1;
        slot.nextKey = randomBytes(KEY_BYTES);
        slot.nextSpec = new SecretKeySpec(slot.nextKey, "AES");
        slot.rotatedAt = now;
        slot.dirty = false;
        // nobody to warn: switch at once. Otherwise listeners get it before the first frame sealed with it.
        slot.activateAt = slot.members.isEmpty() ? now : now + KEY_LEAD_MS;
        activateIfDue(slot, now);
    }

    private void activateIfDue(Slot slot, long now) {
        if (slot.nextKey != null && now >= slot.activateAt) {
            slot.epoch = slot.nextEpoch;
            slot.key = slot.nextKey;
            slot.spec = slot.nextSpec;
            slot.createdAt = now;
            slot.lastSequence = -1;
            slot.nextKey = null;
            slot.nextSpec = null;
        }
    }

    private void rotateNow(Slot slot, long now) {
        slot.epoch = Math.max(slot.epoch, slot.nextEpoch) + 1;
        freshKey(slot, now);
        slot.rotatedAt = now;
        slot.dirty = false;
        for (UUID member : slot.members) {
            Peer peer = peers.get(member);
            if (peer != null) {
                share(peer, now);
            }
        }
    }

    private void freshKey(Slot slot, long now) {
        slot.key = randomBytes(KEY_BYTES);
        slot.spec = new SecretKeySpec(slot.key, "AES");
        slot.createdAt = now;
        slot.lastSequence = -1;
        slot.nextKey = null;
        slot.nextSpec = null;
    }

    private static void forgetSent(Peer peer) {
        peer.identSent = false;
        Arrays.fill(peer.sentEpoch, Integer.MIN_VALUE);
    }

    private Peer peer(UUID uuid, long now) {
        Peer peer = peers.get(uuid);
        if (peer != null) {
            return peer;
        }
        if (peers.size() >= MAX_PEERS) {
            Peer oldest = null;
            for (Peer candidate : peers.values()) {
                if (!candidate.inVoice && (oldest == null || candidate.touchedAt < oldest.touchedAt)) {
                    oldest = candidate;
                }
            }
            if (oldest == null) {
                return null;
            }
            peers.remove(oldest.uuid);
        }
        peer = new Peer(uuid, now);
        peers.put(uuid, peer);
        return peer;
    }

    private void prune(long now) {
        Iterator<Peer> it = peers.values().iterator();
        while (it.hasNext()) {
            Peer peer = it.next();
            if (!peer.inVoice && now - peer.touchedAt > PEER_IDLE_MS) {
                it.remove();
            }
        }
    }

    private void queue(UUID to, byte[] blob) {
        if (outbox.size() >= MAX_OUTBOX) {
            return;
        }
        boolean wasEmpty = outbox.isEmpty();
        outbox.addLast(new ControlPayload.E2eEntry(to, blob));
        if (wasEmpty) {
            wake.run();
        }
    }

    private synchronized UUID currentPlayer() {
        return self;
    }

    private synchronized boolean needsIdentity(UUID player) {
        long now = clock.getAsLong();
        return (!player.equals(self) || identity == null || identity.expiresAt() - now <= IDENTITY_RENEW_MS)
                && now >= identityRetryAt;
    }

    private record Prepared(UUID player, KeyPair pair, byte[] publicRaw, long expiresAt, byte[] blob, String problem,
                            String hint, Boolean keyCheck, long keyExpiresAt) {
        static Prepared failed(UUID player, String problem, String hint, Boolean keyCheck, long keyExpiresAt) {
            return new Prepared(player, null, null, 0, null, problem, hint, keyCheck, keyExpiresAt);
        }
    }

    // outside the lock: the game may have to ask Mojang for its chat key, and it's the game that signs
    private Prepared prepare(UUID player) {
        synchronized (this) {
            identityRetryAt = clock.getAsLong() + IDENTITY_RETRY_MS;
        }
        ProfileKeys.Own own;
        try {
            own = profileKeys.own();
        } catch (Exception e) {
            return Prepared.failed(player, "the game couldn't get its chat key (" + describe(e) + ")", hint(), null, 0);
        }
        if (own == null || own.signer() == null) {
            return Prepared.failed(player, "the game has no chat key for this account: chat is off in its Microsoft "
                    + "settings, the game couldn't reach Mojang, or a mod blocks chat keys", hint(), null, 0);
        }
        Boolean check;
        try {
            check = profileKeys.verify(player, own.expiresAtMillis(), own.publicKey(), own.mojangSignature());
        } catch (RuntimeException e) {
            check = false;
        }
        long now = clock.getAsLong();
        long keyExpiresAt = own.expiresAtMillis();
        if (keyExpiresAt - now <= IDENTITY_RENEW_MS) {
            String when = keyExpiresAt <= now ? "ran out " + span(now - keyExpiresAt) + " ago" : "runs out in "
                    + span(keyExpiresAt - now);
            return Prepared.failed(player, "the chat key " + when + " by this PC's clock, so the clock is probably wrong",
                    null, check, keyExpiresAt);
        }
        try {
            KeyPair pair = KeyPairGenerator.getInstance("X25519").generateKeyPair();
            byte[] publicRaw = rawX25519(pair.getPublic());
            long expiresAt = Math.min(now + IDENTITY_LIFETIME_MS, keyExpiresAt);
            byte[] signature = own.signer().signIdentity(player, publicRaw, expiresAt);
            if (signature == null) {
                return Prepared.failed(player, "the game signed nothing with its chat key", null, check, keyExpiresAt);
            }
            byte[] blob = new Buf().writeByte(TYPE_IDENT).writeByte(VERSION).writeUuid(player).writeBytes(publicRaw)
                    .writeLong(expiresAt).writeLong(keyExpiresAt).writeByteArray(own.publicKey())
                    .writeByteArray(own.mojangSignature()).writeByteArray(signature).toByteArray();
            if (blob.length > ControlPayload.E2E_MAX_BLOB) {
                return Prepared.failed(player, "the chat key is too large to send", null, check, keyExpiresAt);
            }
            return new Prepared(player, pair, publicRaw, expiresAt, blob, null, null, check, keyExpiresAt);
        } catch (Exception e) {
            return Prepared.failed(player, "the game couldn't sign with its chat key (" + describe(e) + ")", null, check,
                    keyExpiresAt);
        }
    }

    private String hint() {
        try {
            return profileKeys.missingKeyHint();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private void install(Prepared prepared, long now) {
        if (self == null || prepared != null && !prepared.player().equals(self)) {
            return;
        }
        if (prepared != null) {
            ownKeyPassesMojangCheck = prepared.keyCheck();
            if (prepared.keyExpiresAt() != 0) {
                ownKeyExpiresAt = prepared.keyExpiresAt();
            }
        }
        if (prepared == null || prepared.blob() == null) {
            if (prepared != null) {
                ownProblem = prepared.hint() == null ? prepared.problem() : prepared.hint();
            }
            if (identity == null && identityRetryAt > now
                    && (!problemReported || now - problemReportedAt >= PROBLEM_REPEAT_MS)) {
                problemReported = true;
                problemReportedAt = now;
                String hint = prepared == null ? null : prepared.hint();
                problem.accept(hint == null ? NO_CHAT_KEY : NO_CHAT_KEY + ". " + hint);
            }
            return;
        }
        identity = new Identity(prepared.pair(), prepared.publicRaw(), prepared.blob(), prepared.expiresAt());
        ownProblem = null;
        if (problemReported) {
            problem.accept(E2E_READY);
        }
        problemReported = false;
        for (Peer peer : peers.values()) {
            peer.pairKey = null;
            forgetSent(peer);
        }
    }

    private SecretKeySpec pairKey(Peer peer) throws GeneralSecurityException {
        if (peer.pairKey != null) {
            return peer.pairKey;
        }
        if (identity == null || peer.publicKey == null) {
            return null;
        }
        KeyAgreement agreement = KeyAgreement.getInstance("X25519");
        agreement.init(identity.pair().getPrivate());
        agreement.doPhase(peer.publicKey, true);
        byte[] shared = agreement.generateSecret();
        int any = 0;
        for (byte b : shared) {
            any |= b;
        }
        if (any == 0) {
            return null;
        }
        boolean selfFirst = self.compareTo(peer.uuid) < 0;
        Buf info = new Buf().writeBytes(LABEL_PAIR);
        if (selfFirst) {
            info.writeUuid(self).writeBytes(identity.publicRaw()).writeUuid(peer.uuid).writeBytes(peer.publicRaw);
        } else {
            info.writeUuid(peer.uuid).writeBytes(peer.publicRaw).writeUuid(self).writeBytes(identity.publicRaw());
        }
        peer.pairKey = new SecretKeySpec(hkdf(shared, info.toByteArray()), "AES");
        return peer.pairKey;
    }

    private Diag diag(UUID player) {
        return diags.computeIfAbsent(player, ignored -> new Diag());
    }

    private void reject(UUID from, long now, String why) {
        Diag diag = diag(from);
        diag.identsRejected++;
        diag.rejection = why;
        diag.rejectedAt = now;
    }

    // the debug readout: why you can or can't be heard, then why each player can or can't be heard
    public synchronized List<String> debugLines(Function<UUID, String> names) {
        long now = clock.getAsLong();
        List<String> lines = new ArrayList<>();
        if (self == null) {
            lines.add("end-to-end: not logged in to the voice relay yet");
            return lines;
        }
        if (identity != null) {
            lines.add("you: identity ok for " + span(identity.expiresAt() - now)
                    + (ownKeyExpiresAt != 0 ? ", chat key valid for " + span(ownKeyExpiresAt - now) : ""));
            if (ownProblem != null) {
                lines.add("  last renewal failed: " + ownProblem);
            }
        } else {
            lines.add("you: NO identity, so nobody can get your voice key and nobody hears you");
            lines.add("  why: " + (ownProblem != null ? ownProblem : "not tried yet"));
            lines.add("  next try " + (identityRetryAt > now ? "in " + span(identityRetryAt - now) : "now"));
        }
        lines.add("Mojang check of your own chat key: " + (ownKeyPassesMojangCheck == null ? "not run (no key)"
                : ownKeyPassesMojangCheck ? "passed" : "FAILED: this game can't check Mojang's signatures, so it ignores "
                + "every player's identity; restart it and check its internet access"));
        Slot voice = slots[VOICE];
        int holders = 0;
        for (Peer peer : peers.values()) {
            if (holds(peer, voice)) {
                holders++;
            }
        }
        lines.add("you sent " + sealedFrames + " voice frames; your voice key is " + span(now - voice.createdAt)
                + " old and " + holders + (holders == 1 ? " player holds it" : " players hold it"));
        if (identsOverBudget > 0) {
            lines.add(identsOverBudget + " identities skipped over the rate limit");
        }
        Set<UUID> others = new LinkedHashSet<>(peers.keySet());
        others.addAll(diags.keySet());
        others.remove(self);
        if (others.isEmpty()) {
            lines.add("no other players yet: voice only flows between players whose games see each other");
            return lines;
        }
        List<UUID> sorted = new ArrayList<>(others);
        sorted.sort(Comparator.comparing((UUID id) -> nameOf(names, id), String.CASE_INSENSITIVE_ORDER));
        for (UUID id : sorted) {
            Peer peer = peers.get(id);
            Diag diag = diags.get(id);
            String range = peer == null ? "not near" : peer.inWhisper ? "in whisper range" : peer.inVoice
                    ? "in voice range" : "out of range";
            String ident;
            if (peer != null && peer.identBlob != null) {
                long left = peer.identExpiresAt - now;
                ident = "identity ok (" + span(left) + " left)";
                if (left > IDENTITY_LIFETIME_MS + CLOCK_SLACK_MS) {
                    ident += ", but their clock looks about " + span(left - IDENTITY_LIFETIME_MS) + " ahead of yours";
                }
            } else if (diag != null && diag.rejection != null) {
                ident = "identity REJECTED (" + diag.identsRejected + "x, last " + span(now - diag.rejectedAt) + " ago): "
                        + diag.rejection;
            } else {
                ident = "no identity from them yet" + (peer != null && peer.identSent ? " (yours was sent)" : "");
            }
            lines.add(nameOf(names, id) + ": " + range + ", " + ident);
            boolean theirs = false;
            if (peer != null) {
                for (long held : peer.received.keySet()) {
                    theirs |= (int) (held >>> 32) == VOICE;
                }
            }
            StringBuilder detail = new StringBuilder("  their voice key: ").append(theirs ? "held" : "MISSING")
                    .append(", yours: ").append(peer != null && holds(peer, voice) ? "sent" : "not sent");
            if (diag != null) {
                detail.append("; heard ").append(diag.opened);
                if (diag.opened > 0) {
                    detail.append(" (last ").append(span(now - diag.lastOpenedAt)).append(" ago)");
                }
                long dropped = diag.noKey + diag.badFrames + diag.replayed;
                if (dropped > 0) {
                    detail.append(", dropped ").append(dropped).append(" (no key ").append(diag.noKey).append(", bad ")
                            .append(diag.badFrames).append(", replayed ").append(diag.replayed).append(')');
                }
                if (diag.keysUnusable > 0) {
                    detail.append("; ").append(diag.keysUnusable).append(" unusable key messages");
                }
            }
            lines.add(detail.toString());
        }
        return lines;
    }

    private static boolean holds(Peer peer, Slot slot) {
        int sent = peer.sentEpoch[slot.id];
        return sent == slot.epoch || (slot.nextKey != null && sent == slot.nextEpoch);
    }

    private static String nameOf(Function<UUID, String> names, UUID id) {
        String name = null;
        try {
            name = names.apply(id);
        } catch (RuntimeException ignored) {
            // no name: the short id will do
        }
        return name != null && !name.isBlank() ? name : id.toString().substring(0, 8);
    }

    static String span(long millis) {
        long s = Math.max(0, millis) / 1000;
        if (s < 60) {
            return s + "s";
        }
        long m = s / 60;
        if (m < 60) {
            return m + "m " + s % 60 + "s";
        }
        long h = m / 60;
        return h < 48 ? h + "h " + m % 60 + "m" : h / 24 + "d " + h % 24 + "h";
    }

    private static String describe(Exception e) {
        String message = e.getMessage();
        String type = e.getClass().getSimpleName();
        if (message == null || message.isBlank()) {
            return type;
        }
        return type + ": " + (message.length() > 80 ? message.substring(0, 80) : message);
    }

    private static byte[] keyAad(int slot, int epoch, UUID from, UUID to) {
        return new Buf().writeBytes(LABEL_KEY).writeByte(slot).writeInt(epoch).writeUuid(from).writeUuid(to).toByteArray();
    }

    private static byte[] audioAad(UUID sender, long sequence, int slot, int epoch) {
        return new Buf().writeBytes(LABEL_AUDIO).writeUuid(sender).writeLong(sequence).writeByte(slot).writeInt(epoch)
                .toByteArray();
    }

    private static long receivedId(int slot, int epoch) {
        return ((long) slot << 32) | (epoch & 0xFFFFFFFFL);
    }

    private static byte[] gcm(int mode, SecretKeySpec key, byte[] nonce, byte[] aad, byte[] in, int offset, int length)
            throws GeneralSecurityException {
        Cipher cipher = GCM.get();
        cipher.init(mode, key, new GCMParameterSpec(TAG_BYTES * 8, nonce));
        cipher.updateAAD(aad);
        return cipher.doFinal(in, offset, length);
    }

    static byte[] hkdf(byte[] secret, byte[] info) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SALT, "HmacSHA256"));
        byte[] prk = mac.doFinal(secret);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info);
        mac.update((byte) 1);
        return mac.doFinal();
    }

    static byte[] rawX25519(PublicKey key) throws GeneralSecurityException {
        byte[] encoded = key.getEncoded();
        if (encoded.length != X25519_X509.length + 32
                || !Arrays.equals(encoded, 0, X25519_X509.length, X25519_X509, 0, X25519_X509.length)) {
            throw new GeneralSecurityException("unexpected X25519 encoding");
        }
        return Arrays.copyOfRange(encoded, X25519_X509.length, encoded.length);
    }

    static PublicKey x25519(byte[] raw) throws GeneralSecurityException {
        byte[] encoded = Arrays.copyOf(X25519_X509, X25519_X509.length + 32);
        System.arraycopy(raw, 0, encoded, X25519_X509.length, 32);
        return KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(encoded));
    }

    private byte[] randomBytes(int count) {
        byte[] bytes = new byte[count];
        random.nextBytes(bytes);
        return bytes;
    }

    private static int roundUp(int value, int step) {
        return (value + step - 1) / step * step;
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }
}
