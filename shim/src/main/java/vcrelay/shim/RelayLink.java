package vcrelay.shim;

import vcrelay.codec.Buf;
import vcrelay.codec.ClientGroup;
import vcrelay.codec.CodecException;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.MojangHash;
import vcrelay.codec.PlayerState;
import vcrelay.codec.Secret;
import vcrelay.codec.ServerName;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.regex.Pattern;

public final class RelayLink implements AutoCloseable {
    public static final Set<String> FATAL_ERRORS = Set.of(
            "replaced", "server_not_allowed", "unsupported_protocol", "bad_server", "bad_username");
    static final int CLOSE_REPLACED = 4000;
    public static final String SESSION_EXPIRED = "session expired please restart";
    static final int MAX_QUEUED = 64;
    static final int MAX_INFLIGHT_FOR_VISIBLE = 4;
    static final int MAX_FRAME_BYTES = 128 << 10;
    static final double INBOUND_BYTES_PER_SECOND = 256 << 10;
    static final double INBOUND_BYTES_BURST = 1 << 20;
    static final long MAX_QUEUED_BYTES = 2 << 20;
    static final long DROP_WINDOW_NANOS = TimeUnit.MINUTES.toNanos(1);
    static final long MAX_BACKOFF_MS = 60_000;
    static final long HEARTBEAT_MS = 10_000;

    static final int INBOUND_PER_SECOND = 100;
    static final int INBOUND_BURST = 200;
    static final double STATES_PER_SECOND = 5;
    static final int MAX_STATES_PER_PACKET = 1024;
    static final int MAX_TRACKED_PLAYERS = 2048;
    static final int MAX_GROUPS = 64;
    static final int MAX_DROPPED = 10_000;
    static final double MIN_BAND = 8;
    static final int MAX_JOINS = 3;
    static final long JOIN_WINDOW_MS = TimeUnit.MINUTES.toMillis(10);
    static final long STABLE_MS = 60_000;
    static final float WHISPER_BAND = 24f;
    static final double DEFAULT_VOICE_DISTANCE = 48;
    static final int MAX_VISIBLE_SENT = 256;
    static final long E2E_FLUSH_MS = 100;
    static final int E2E_BATCH_BYTES = 48 << 10;
    static final int E2E_BATCHES_PER_FLUSH = 2;

    private static final Pattern NONCE = Pattern.compile("[0-9a-f]{16,64}");
    private static final Pattern PLAYER_NAME = Pattern.compile("[A-Za-z0-9_]{1,16}");
    private static final Pattern GROUP_NAME = Pattern.compile(vcrelay.codec.SvcConstants.GROUP_REGEX);
    private static final Set<String> INBOUND_CHANNELS = Set.of("voicechat:secret", "voicechat:state",
            "voicechat:states", "voicechat:remove_state", "voicechat:add_group", "voicechat:remove_group",
            "voicechat:joined_group");
    private static final String REQUEST_SECRET = "voicechat:request_secret";
    private static final String SKIP = "";

    public interface Listener {
        void joinServer(String serverId) throws Exception;

        String username();

        void onVoicechat(String channel, byte[] body);

        void onAuthenticated(UUID player, String name, boolean reconnect);

        void onStatus(String message, boolean error);
    }

    public enum State { CONNECTING, HANDSHAKE, AUTHED, WAITING, STOPPED }

    private final URI uri;
    private final String relayHost;
    private final String mcServer;
    private final String clientVersion;
    private final Listener listener;
    private final long initialBackoffMs;
    private final ScheduledExecutorService executor;
    private final HttpClient http;
    private final E2e e2e;
    private final java.util.concurrent.atomic.AtomicBoolean e2eFlushPending = new java.util.concurrent.atomic.AtomicBoolean();
    private volatile Secret voiceSecret;
    private final AtomicInteger dropped = new AtomicInteger();
    private final java.util.concurrent.atomic.AtomicLong dropWindowStart = new java.util.concurrent.atomic.AtomicLong(System.nanoTime());
    private final java.util.concurrent.atomic.AtomicLong queuedBytes = new java.util.concurrent.atomic.AtomicLong();
    private volatile State publicState = State.CONNECTING;
    private volatile boolean stoppedFatally;

    private State state = State.CONNECTING;
    private int generation;
    private WebSocket ws;
    private String resumeToken;
    private UUID authedAs;
    private boolean everAuthed;
    private boolean lossAnnounced;
    private boolean challengeAnswered;
    private long authedAtNanos;
    private long backoffMs;
    private int secretsOwed;
    private double voiceDistance = DEFAULT_VOICE_DISTANCE;
    private boolean distancePinned;
    private final ArrayDeque<Long> joinTimes = new ArrayDeque<>();
    private final Set<UUID> trackedPlayers = new HashSet<>();
    private final Set<UUID> trackedGroups = new HashSet<>();
    private final ArrayDeque<byte[]> queued = new ArrayDeque<>();
    private final TokenBucket statesLimit = new TokenBucket(STATES_PER_SECOND, STATES_PER_SECOND);
    private final TokenBucket statusLimit = new TokenBucket(0.2, 4);
    private CompletableFuture<?> sendChain = CompletableFuture.completedFuture(null);
    private int inflight;
    private long lastSentNanos;
    private String lastStatus;

    public RelayLink(URI uri, String mcServer, String clientVersion, Listener listener, ProfileKeys profileKeys) {
        this(uri, mcServer, clientVersion, listener, profileKeys, 1000);
    }

    RelayLink(URI uri, String mcServer, String clientVersion, Listener listener, ProfileKeys profileKeys,
              long initialBackoffMs) {
        this.uri = uri;
        this.relayHost = ServerName.normalize(uri.getHost());
        this.mcServer = mcServer;
        this.clientVersion = clientVersion;
        this.listener = listener;
        this.initialBackoffMs = initialBackoffMs;
        this.backoffMs = initialBackoffMs;
        this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "vcrelay-link");
            thread.setDaemon(true);
            return thread;
        });
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        this.e2e = new E2e(profileKeys, System::currentTimeMillis, this::scheduleE2eFlush,
                message -> post(() -> listener.onStatus(SafeText.forChat(message), !E2e.E2E_READY.equals(message))));
    }

    public void start() {
        post(this::connect);
        executor.scheduleAtFixedRate(() -> heartbeat(), HEARTBEAT_MS, HEARTBEAT_MS, TimeUnit.MILLISECONDS);
    }

    // the debug readout for a debug command: the relay link, then end-to-end voice for you and each player
    public List<String> debugLines(Function<UUID, String> names) {
        List<String> lines = new ArrayList<>();
        lines.add("relay " + relayHost + ": " + state);
        lines.addAll(e2e.debugLines(names));
        return lines;
    }

    // a debug command's whole readout: these lines now, then the clock check once the relay answers (from another
    // thread). `out` gets each line and whether it points at a problem.
    public void debug(Function<UUID, String> names, BiConsumer<String, Boolean> out) {
        out.accept("voice debug:", false);
        for (String line : debugLines(names)) {
            out.accept(line, line.contains("NO identity") || line.contains("REJECTED") || line.contains("FAILED")
                    || line.contains("MISSING"));
        }
        clockOffsetMillis().whenComplete((offset, error) -> {
            if (error != null) {
                out.accept("clock check: couldn't reach the relay", true);
                return;
            }
            long off = Math.abs(offset);
            if (off < 2000) {
                out.accept("clock: in step with the relay", false);
                return;
            }
            boolean bad = off > TimeUnit.HOURS.toMillis(1);
            out.accept("clock: this PC is " + E2e.span(off) + (offset > 0 ? " ahead of" : " behind") + " the relay"
                    + (bad ? ": fix it, a clock that far off can stop end-to-end voice" : ""), bad);
        });
    }

    // how far this PC's clock is from the relay's, from the Date header of its /healthz: positive = this PC is ahead
    public CompletableFuture<Long> clockOffsetMillis() {
        String scheme = "wss".equalsIgnoreCase(uri.getScheme()) ? "https" : "http";
        URI health = URI.create(scheme + "://" + uri.getRawAuthority() + "/healthz");
        long sent = System.currentTimeMillis();
        HttpRequest request = HttpRequest.newBuilder(health).timeout(Duration.ofSeconds(10)).GET().build();
        return http.sendAsync(request, HttpResponse.BodyHandlers.discarding()).thenApply(response -> offsetFrom(
                response.headers().firstValue("date").orElseThrow(() -> new IllegalStateException("no Date from the relay")),
                sent, System.currentTimeMillis()));
    }

    // a Date header only has whole seconds, so on average the relay's clock is half a second past it
    static long offsetFrom(String httpDate, long sentAt, long receivedAt) {
        long relay = ZonedDateTime.parse(httpDate, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli();
        return (sentAt + receivedAt) / 2 - (relay + 500);
    }

    public State state() {
        return publicState;
    }

    public boolean stoppedFatally() {
        return stoppedFatally;
    }

    public String mcServer() {
        return mcServer;
    }

    // seals outgoing and opens incoming voice frames
    public E2e e2e() {
        return e2e;
    }

    // the secret of the current voice session, for code that sits between SVC and its UDP socket
    public Secret voiceSecret() {
        return voiceSecret;
    }

    public void sendVoicechat(String channel, byte[] body) {
        byte[] frame = new Buf().writeUtf(channel, ControlPayload.CHANNEL_MAX).writeBytes(body).toByteArray();
        post(() -> {
            if (state == State.STOPPED) {
                return;
            }
            if (state != State.AUTHED && queued.size() >= MAX_QUEUED) {
                return;
            }
            if (channel.equals(REQUEST_SECRET)) {
                secretsOwed = Math.min(secretsOwed + 1, 2); // the relay may answer each request once
            }
            if (state == State.AUTHED) {
                transmit(frame);
            } else {
                queued.addLast(frame);
            }
        });
    }

    public void sendVisible(List<ControlPayload.Seen> seen) {
        List<ControlPayload.Seen> copy = List.copyOf(seen);
        post(() -> {
            if (state != State.AUTHED || inflight >= MAX_INFLIGHT_FOR_VISIBLE) {
                return;
            }
            float voice = (float) voiceDistance;
            float whisper = Math.min(WHISPER_BAND, voice);
            List<ControlPayload.Seen> banded = new ArrayList<>();
            for (ControlPayload.Seen s : copy) {
                float d = s.distance();
                if (!(d >= 0) || d > voice) {
                    continue;
                }
                banded.add(new ControlPayload.Seen(s.player(), d <= whisper ? whisper : voice));
                if (banded.size() >= MAX_VISIBLE_SENT) {
                    break;
                }
            }
            transmit(ControlPayload.encodeFrame(new ControlPayload.Visible(banded)));
            e2e.onVisible(banded, whisper); // after the report, so the relay already knows who we see
            flushE2e();
        });
    }

    private void scheduleE2eFlush() {
        if (!e2eFlushPending.compareAndSet(false, true)) {
            return;
        }
        try {
            executor.schedule(() -> {
                e2eFlushPending.set(false);
                post(this::flushE2e);
            }, E2E_FLUSH_MS, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            e2eFlushPending.set(false);
        }
    }

    // batched and paced, so key traffic stays far below the relay's per-connection message limit
    private void flushE2e() {
        if (state != State.AUTHED) {
            return;
        }
        for (int i = 0; i < E2E_BATCHES_PER_FLUSH; i++) {
            List<ControlPayload.E2eEntry> batch = e2e.drain(E2E_BATCH_BYTES);
            if (batch.isEmpty()) {
                return;
            }
            transmit(ControlPayload.encodeFrame(new ControlPayload.E2e(batch)));
        }
        if (e2e.pending()) {
            scheduleE2eFlush();
        }
    }

    @Override
    public void close() {
        post(this::stop);
    }

    private void connect() {
        if (state == State.STOPPED) {
            return;
        }
        int gen = ++generation;
        setState(State.CONNECTING);
        CompletableFuture<WebSocket> opening;
        try {
            opening = http.newWebSocketBuilder().connectTimeout(Duration.ofSeconds(10))
                    .buildAsync(uri, new SocketListener(gen));
        } catch (RuntimeException e) {
            connectionLost("can't open the voice relay connection");
            return;
        }
        opening.whenComplete((socket, error) -> post(() -> onOpened(gen, socket, error)));
    }

    private void onOpened(int gen, WebSocket socket, Throwable error) {
        if (gen != generation || state == State.STOPPED) {
            if (socket != null) {
                socket.abort();
            }
            return;
        }
        if (error != null) {
            connectionLost("can't reach the voice relay (" + rootMessage(error) + ")");
            return;
        }
        ws = socket;
        sendChain = CompletableFuture.completedFuture(null);
        inflight = 0;
        challengeAnswered = false;
        setState(State.HANDSHAKE);
        transmit(ControlPayload.encodeFrame(new ControlPayload.Hello(
                ControlPayload.RELAY_PROTOCOL_VERSION, clientVersion, mcServer, resumeToken)));
    }

    private void onFrame(int gen, byte[] frame) {
        if (gen != generation || state == State.STOPPED) {
            return;
        }
        if (dropped.get() > MAX_DROPPED) {
            fatal("voice relay is flooding your game; voice is off until you rejoin");
            return;
        }
        if (System.nanoTime() - dropWindowStart.get() > DROP_WINDOW_NANOS) {
            dropWindowStart.set(System.nanoTime());
            dropped.set(0);
        }
        String channel;
        byte[] body;
        try {
            Buf buf = Buf.wrap(frame);
            channel = buf.readUtf(ControlPayload.CHANNEL_MAX);
            body = buf.readRemaining();
        } catch (CodecException e) {
            fatal("voice relay sent invalid data; voice is off until you rejoin");
            return;
        }
        if (channel.startsWith("voicechat:")) {
            onVoicechatFrame(channel, body);
            return;
        }
        ControlPayload payload;
        try {
            payload = ControlPayload.decodeBody(channel, Buf.wrap(body));
        } catch (CodecException e) {
            dropped.incrementAndGet();
            return;
        }
        if (payload instanceof ControlPayload.Challenge challenge) {
            onChallenge(gen, challenge);
        } else if (payload instanceof ControlPayload.AuthOk ok) {
            onAuthOk(ok);
        } else if (payload instanceof ControlPayload.RelayError error) {
            onRelayError(error);
        } else if (payload instanceof ControlPayload.E2e message && state == State.AUTHED) {
            for (ControlPayload.E2eEntry entry : message.entries()) {
                e2e.onMessage(entry.peer(), entry.blob());
            }
        }
    }

    private void onVoicechatFrame(String channel, byte[] body) {
        if (state != State.AUTHED || !INBOUND_CHANNELS.contains(channel)) {
            dropped.incrementAndGet();
            return;
        }
        if (channel.equals("voicechat:states") && !statesLimit.tryAcquire()) {
            dropped.incrementAndGet();
            return;
        }
        ControlPayload payload;
        try {
            Buf buf = Buf.wrap(body);
            payload = ControlPayload.decodeBody(channel, buf);
            if (buf.readableBytes() != 0) {
                throw new CodecException("trailing bytes");
            }
        } catch (CodecException e) {
            fatal("voice relay sent invalid data; voice is off until you rejoin");
            return;
        }
        String problem = vet(payload);
        if (problem == SKIP) {
            dropped.incrementAndGet();
            return;
        }
        if (problem != null) {
            fatal("voice relay sent " + problem + "; voice is off until you rejoin");
            return;
        }
        listener.onVoicechat(channel, body);
    }

    private String vet(ControlPayload payload) {
        if (payload instanceof ControlPayload.SecretInfo secret) {
            if (secretsOwed <= 0) {
                return SKIP;
            }
            secretsOwed--;
            return vetSecret(secret);
        }
        if (payload instanceof ControlPayload.State single) {
            return vetPlayer(single.state());
        }
        if (payload instanceof ControlPayload.States states) {
            if (states.states().size() > MAX_STATES_PER_PACKET) {
                return "too many players at once";
            }
            trackedPlayers.clear(); // a full list replaces what we knew
            for (PlayerState player : states.states()) {
                String problem = vetPlayer(player);
                if (problem != null) {
                    return problem;
                }
            }
            return null;
        }
        if (payload instanceof ControlPayload.AddGroup add) {
            ClientGroup group = add.group();
            if (!GROUP_NAME.matcher(group.name()).matches() || group.name().indexOf('\u00a7') >= 0
                    || !SafeText.clean(group.name(), 32).equals(group.name())) {
                return SKIP;
            }
            trackedGroups.add(group.id());
            return trackedGroups.size() > MAX_GROUPS ? "too many groups" : null;
        }
        if (payload instanceof ControlPayload.RemoveState remove) {
            trackedPlayers.remove(remove.player());
        } else if (payload instanceof ControlPayload.RemoveGroup remove) {
            trackedGroups.remove(remove.group());
        }
        return null;
    }

    private String vetPlayer(PlayerState player) {
        if (!PLAYER_NAME.matcher(player.name()).matches()) {
            return "an invalid player name";
        }
        trackedPlayers.add(player.uuid());
        return trackedPlayers.size() > MAX_TRACKED_PLAYERS ? "too many players" : null;
    }

    private String vetSecret(ControlPayload.SecretInfo secret) {
        String voiceHost = secret.voiceHost();
        if (voiceHost.isBlank() || voiceHost.chars().allMatch(Character::isDigit)) {
            return "a voice address that isn't the relay";
        }
        URI parsed;
        try {
            parsed = new URI("voicechat://" + voiceHost);
        } catch (URISyntaxException e) {
            return "an invalid voice address";
        }
        if (parsed.getHost() == null || !ServerName.normalize(parsed.getHost()).equals(relayHost)) {
            return "a voice address that isn't the relay";
        }
        if (parsed.getPort() == 0 || parsed.getPort() > 65535 || secret.serverPort() < 1 || secret.serverPort() > 65535) {
            return "an invalid voice port";
        }
        if (secret.mtuSize() < 128 || secret.mtuSize() > 2048 || secret.keepAlive() < 100 || secret.keepAlive() > 60_000
                || !(secret.voiceDistance() > 0 && secret.voiceDistance() <= 256)) {
            return "invalid voice settings";
        }
        if (authedAs != null && !authedAs.equals(secret.player())) {
            return "a voice secret for someone else";
        }
        if (!distancePinned) {
            voiceDistance = Math.max(MIN_BAND, Math.min(DEFAULT_VOICE_DISTANCE, secret.voiceDistance()));
            distancePinned = true;
        }
        voiceSecret = secret.secret();
        e2e.newVoiceSession();
        return null;
    }

    private void onChallenge(int gen, ControlPayload.Challenge challenge) {
        if (state != State.HANDSHAKE || challengeAnswered) {
            return;
        }
        challengeAnswered = true;
        if (!relayHost.equals(ServerName.normalize(challenge.relayHost()))) {
            fatal("voice relay is named " + SafeText.clean(challenge.relayHost(), 64) + " but your relay_url says "
                    + relayHost + ": fix relay_url in vcrelay-shim.properties");
            return;
        }
        if (!NONCE.matcher(challenge.nonce()).matches()) {
            fatal("voice relay sent a malformed login challenge");
            return;
        }
        long now = System.currentTimeMillis();
        while (!joinTimes.isEmpty() && now - joinTimes.peekFirst() > JOIN_WINDOW_MS) {
            joinTimes.pollFirst();
        }
        if (joinTimes.size() >= MAX_JOINS) {
            fatal("voice relay keeps asking for a Mojang login; stopped to protect your account");
            return;
        }
        joinTimes.addLast(now);
        String serverId = MojangHash.relayServerId(relayHost, challenge.nonce());
        try {
            listener.joinServer(serverId);
        } catch (Exception e) {
            if (mojangUnavailable(e)) {
                joinTimes.pollLast(); // Mojang's outage, not the relay asking again: retried with backoff instead
                connectionLost("Mojang's login servers didn't answer");
            } else {
                fatal(SESSION_EXPIRED);
            }
            return;
        }
        if (gen != generation || state != State.HANDSHAKE) {
            return;
        }
        transmit(ControlPayload.encodeFrame(new ControlPayload.Verify(listener.username())));
    }

    private void onAuthOk(ControlPayload.AuthOk ok) {
        if (state != State.HANDSHAKE) {
            return;
        }
        if (!ok.name().equalsIgnoreCase(listener.username())) {
            fatal("voice relay logged you in as someone else; voice is off until you rejoin");
            return;
        }
        resumeToken = ok.resumeToken() == null || ok.resumeToken().isEmpty() ? null : ok.resumeToken();
        authedAs = ok.player();
        boolean reconnect = everAuthed;
        everAuthed = true;
        lossAnnounced = false;
        authedAtNanos = System.nanoTime();
        trackedPlayers.clear();
        trackedGroups.clear();
        setState(State.AUTHED);
        status(reconnect ? "reconnected to the voice relay" : "connected to voice relay " + relayHost, false);
        while (!queued.isEmpty()) {
            transmit(queued.pollFirst());
        }
        e2e.start(ok.player());
        listener.onAuthenticated(ok.player(), ok.name(), reconnect);
    }

    private void onRelayError(ControlPayload.RelayError error) {
        if (FATAL_ERRORS.contains(error.code())) {
            fatal(describe(error));
        } else if (!error.code().equals("rate_limited")) {
            status(describe(error), true);
        }
    }

    static String describe(ControlPayload.RelayError error) {
        return switch (error.code()) {
            case "replaced" -> "voice relay: your account connected from somewhere else";
            case "server_not_allowed" -> "this voice relay doesn't serve this server";
            case "auth_failed" -> "voice relay couldn't verify your account, retrying";
            case "auth_timeout" -> "voice relay login took too long, retrying";
            case "incompatible_version" -> "voice relay doesn't support this Simple Voice Chat version";
            case "unsupported_protocol" -> "voice relay and this mod are different versions; update whichever is older";
            case "not_on_2b2t" -> "voice turns on once you're on 2b2t's main server (not in the queue)";
            case "groups_disabled" -> "groups are off on this voice relay";
            case "bad_server", "bad_username" -> "voice relay refused this connection";
            default -> "voice relay: " + SafeText.clean(error.message(), 80) + " (" + SafeText.clean(error.code(), 24) + ")";
        };
    }

    private void onSocketGone(int gen, int code, String reason) {
        if (gen != generation || state == State.STOPPED) {
            return;
        }
        if (code == CLOSE_REPLACED) {
            fatal("voice relay: your account connected from somewhere else");
            return;
        }
        connectionLost(reason == null || reason.isBlank() ? "connection closed" : SafeText.clean(reason, 60));
    }

    // authlib reports outages, timeouts and 5xx as AuthenticationUnavailableException; a refused session is something else
    static boolean mojangUnavailable(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof java.io.IOException || t.getClass().getSimpleName().equals("AuthenticationUnavailableException")) {
                return true;
            }
        }
        return false;
    }

    private void connectionLost(String reason) {
        if (state == State.STOPPED) {
            return;
        }
        if (state == State.AUTHED && System.nanoTime() - authedAtNanos >= TimeUnit.MILLISECONDS.toNanos(STABLE_MS)) {
            backoffMs = initialBackoffMs;
        }
        WebSocket socket = ws;
        ws = null;
        if (socket != null) {
            socket.abort();
        }
        if (everAuthed) {
            queued.clear();
            secretsOwed = 0;
        }
        e2e.relayLost();
        if (reason != null && !lossAnnounced) {
            status(everAuthed ? "lost connection to the voice relay, reconnecting" : reason + ", retrying", true);
            lossAnnounced = true;
        }
        setState(State.WAITING);
        long delay = (long) (backoffMs * ThreadLocalRandom.current().nextDouble(0.8, 1.2));
        backoffMs = Math.min(backoffMs * 2, MAX_BACKOFF_MS);
        int gen = ++generation;
        executor.schedule(() -> {
            if (gen == generation) {
                connect();
            }
        }, delay, TimeUnit.MILLISECONDS);
    }

    private void fatal(String message) {
        if (state == State.STOPPED) {
            return;
        }
        stoppedFatally = true;
        lastStatus = null;
        statusLimit.refill();
        status(message, true);
        stop();
    }

    private void stop() {
        if (state == State.STOPPED) {
            return;
        }
        setState(State.STOPPED);
        generation++;
        queued.clear();
        WebSocket socket = ws;
        ws = null;
        if (socket != null) {
            socket.sendClose(WebSocket.NORMAL_CLOSURE, "bye").orTimeout(2, TimeUnit.SECONDS)
                    .whenComplete((ignored, error) -> socket.abort());
        }
        executor.schedule(() -> {
            executor.shutdownNow();
            http.shutdownNow();
        }, 3, TimeUnit.SECONDS);
    }

    private void heartbeat() {
        WebSocket socket = ws;
        if (socket != null && state == State.AUTHED && System.nanoTime() - lastSentNanos > TimeUnit.MILLISECONDS.toNanos(HEARTBEAT_MS)) {
            enqueue(socket, () -> socket.sendPing(ByteBuffer.allocate(0)));
        }
    }

    private void transmit(byte[] frame) {
        WebSocket socket = ws;
        if (socket != null) {
            enqueue(socket, () -> socket.sendBinary(ByteBuffer.wrap(frame), true));
        }
    }

    private void enqueue(WebSocket socket, java.util.function.Supplier<CompletableFuture<WebSocket>> send) {
        inflight++;
        lastSentNanos = System.nanoTime();
        sendChain = sendChain.handle((ignored, error) -> null)
                .thenCompose(ignored -> send.get())
                .whenComplete((ignored, error) -> post(() -> {
                    inflight--;
                    if (error != null && socket == ws) {
                        connectionLost("send failed: " + rootMessage(error));
                    }
                }));
    }

    private void setState(State next) {
        state = next;
        publicState = next;
    }

    private void status(String message, boolean error) {
        String clean = SafeText.forChat(message);
        if (clean.equals(lastStatus) || !statusLimit.tryAcquire()) {
            return;
        }
        lastStatus = clean;
        listener.onStatus(clean, error);
    }

    private void post(Runnable task) {
        try {
            executor.execute(() -> {
                try {
                    task.run();
                } catch (RuntimeException e) {
                    connectionLost("internal error");
                }
            });
        } catch (RejectedExecutionException ignored) {
            // link already shut down
        }
    }

    static String rootMessage(Throwable error) {
        Throwable root = error;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String message = root.getMessage();
        return SafeText.clean(message == null || message.isBlank() ? root.getClass().getSimpleName() : message, 100);
    }

    static final class TokenBucket {
        private final double perNano;
        private final double burst;
        private double tokens;
        private long last = System.nanoTime();

        TokenBucket(double perSecond, double burst) {
            this.perNano = perSecond / 1e9;
            this.burst = burst;
            this.tokens = burst;
        }

        boolean tryAcquire() {
            return tryAcquire(1);
        }

        boolean tryAcquire(double amount) {
            long now = System.nanoTime();
            tokens = Math.min(burst, tokens + (now - last) * perNano);
            last = now;
            if (tokens >= amount) {
                tokens -= amount;
                return true;
            }
            return false;
        }

        void refill() {
            tokens = burst;
        }
    }

    private final class SocketListener implements WebSocket.Listener {
        private final int gen;
        private final ByteArrayOutputStream partial = new ByteArrayOutputStream();
        private final TokenBucket inbound = new TokenBucket(INBOUND_PER_SECOND, INBOUND_BURST);
        private final TokenBucket inboundBytes = new TokenBucket(INBOUND_BYTES_PER_SECOND, INBOUND_BYTES_BURST);

        SocketListener(int gen) {
            this.gen = gen;
        }

        @Override
        public void onOpen(WebSocket webSocket) {
            webSocket.request(1);
        }

        @Override
        public CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
            if (partial.size() + data.remaining() > MAX_FRAME_BYTES) {
                webSocket.abort();
                post(() -> onSocketGone(gen, -1, "relay sent an oversized message"));
                return null;
            }
            byte[] chunk = new byte[data.remaining()];
            data.get(chunk);
            partial.writeBytes(chunk);
            if (last) {
                byte[] frame = partial.toByteArray();
                partial.reset();
                boolean accepted = inbound.tryAcquire() && inboundBytes.tryAcquire(frame.length);
                if (accepted && queuedBytes.addAndGet(frame.length) > MAX_QUEUED_BYTES) {
                    queuedBytes.addAndGet(-frame.length);
                    accepted = false;
                }
                if (accepted) {
                    post(() -> {
                        queuedBytes.addAndGet(-frame.length);
                        onFrame(gen, frame);
                    });
                } else {
                    dropped.incrementAndGet();
                }
            }
            webSocket.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
            webSocket.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            post(() -> onSocketGone(gen, statusCode, reason));
            return null;
        }

        @Override
        public void onError(WebSocket webSocket, Throwable error) {
            post(() -> onSocketGone(gen, -1, rootMessage(error)));
        }
    }
}
