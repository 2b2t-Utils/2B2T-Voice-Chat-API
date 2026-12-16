package vcrelay.relay;

import vcrelay.codec.CodecException;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.MojangHash;
import vcrelay.relay.ws.WebSocketConnection;
import vcrelay.relay.ws.WebSocketServer;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.regex.Pattern;

final class ControlSession implements WebSocketServer.Listener {
    private enum Phase { AWAIT_HELLO, AWAIT_VERIFY, AUTHED, CLOSED }

    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9_]{1,16}");
    private static final Pattern SERVER = Pattern.compile("[a-z0-9.\\-\\[\\]:]{1,255}");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Relay relay;
    private final RelayConfig config;
    private final WebSocketConnection connection;
    private final Authenticator authenticator;
    private final SessionTokens tokens;
    private final String authHost;
    private final AddressLimits loginLimits;
    private final Runnable onEnd;
    private final Runnable leftPending;
    private final java.util.concurrent.atomic.AtomicBoolean pending = new java.util.concurrent.atomic.AtomicBoolean(true);
    private final java.util.concurrent.ScheduledFuture<?> deadline;
    private static final java.util.concurrent.ScheduledThreadPoolExecutor DEADLINES = deadlines();
    private final RateLimiter messageLimit;
    private final LinkedBlockingQueue<Out> outbox = new LinkedBlockingQueue<>(2048);

    private volatile Phase phase = Phase.AWAIT_HELLO;
    private volatile boolean ended;
    private volatile String mcServer;
    private volatile String clientVersion = "?";
    private String serverId;
    private volatile UUID uuid;
    private volatile String name;

    ControlSession(Relay relay, RelayConfig config, WebSocketConnection connection, Authenticator authenticator,
                   SessionTokens tokens, String authHost, AddressLimits loginLimits, Runnable onEnd,
                   Runnable leftPending) {
        this.relay = relay;
        this.config = config;
        this.connection = connection;
        this.authenticator = authenticator;
        this.tokens = tokens;
        this.authHost = authHost;
        this.loginLimits = loginLimits;
        this.onEnd = onEnd;
        this.leftPending = leftPending;
        this.messageLimit = new RateLimiter(config.controlMessagesPerSecond, config.controlMessagesPerSecond * 2);
        Thread.ofVirtual().name("ws-out-" + connection.remoteAddress()).start(this::drainOutbox);
        this.deadline = DEADLINES.schedule(this::enforceHandshakeDeadline, config.handshakeTimeoutSeconds,
                java.util.concurrent.TimeUnit.SECONDS);
    }

    private static java.util.concurrent.ScheduledThreadPoolExecutor deadlines() {
        java.util.concurrent.ScheduledThreadPoolExecutor executor = new java.util.concurrent.ScheduledThreadPoolExecutor(1, r -> {
            Thread thread = new Thread(r, "handshake-deadlines");
            thread.setDaemon(true);
            return thread;
        });
        executor.setRemoveOnCancelPolicy(true);
        return executor;
    }

    private void leavePending() {
        if (pending.compareAndSet(true, false)) {
            deadline.cancel(false);
            leftPending.run();
        }
    }

    private void enforceHandshakeDeadline() {
        Phase current = phase;
        if (!ended && (current == Phase.AWAIT_HELLO || current == Phase.AWAIT_VERIFY)) {
            closeAfterError("auth_timeout", "authentication took too long");
        }
    }

    UUID uuid() {
        return uuid;
    }

    String name() {
        return name;
    }

    String mcServer() {
        return mcServer;
    }

    String remoteAddress() {
        return connection.remoteAddress();
    }

    private record Out(byte[] frame, int closeCode, String closeReason) {
    }

    void send(ControlPayload payload) {
        if (ended) {
            return;
        }
        if (!outbox.offer(new Out(ControlPayload.encodeFrame(payload), 0, null))) {
            Log.warn("%s: outbound queue full, dropping slow client", describe());
            outbox.clear();
            connection.close(1008, "too slow");
        }
    }

    void sendError(String code, String message) {
        send(new ControlPayload.RelayError(code, message));
    }

    void close(int code, String reason) {
        if (!outbox.offer(new Out(null, code, reason))) {
            connection.close(code, reason);
        }
    }

    private void closeAfterError(String code, String message) {
        sendError(code, message);
        close(1008, code);
        phase = Phase.CLOSED;
    }

    private void drainOutbox() {
        try {
            while (true) {
                Out out = outbox.take();
                if (out.frame() == null) {
                    if (out.closeCode() >= 0) {
                        connection.close(out.closeCode(), out.closeReason());
                    }
                    return;
                }
                connection.sendBinary(out.frame());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException e) {
            connection.close(1011, "write failed");
        }
    }

    @Override
    public void onMessage(byte[] message) {
        if (phase == Phase.CLOSED) {
            return;
        }
        if (!messageLimit.tryAcquire()) {
            closeAfterError("rate_limited", "too many control messages");
            return;
        }
        ControlPayload payload;
        try {
            payload = ControlPayload.decodeFrame(message);
        } catch (CodecException e) {
            Log.debug("%s: bad payload: %s", describe(), e.getMessage());
            sendError("bad_payload", e.getMessage());
            return;
        }
        switch (phase) {
            case AWAIT_HELLO -> onHello(payload);
            case AWAIT_VERIFY -> onVerify(payload);
            case AUTHED -> relay.onControl(this, payload);
            case CLOSED -> {
            }
        }
    }

    private void onHello(ControlPayload payload) {
        if (!(payload instanceof ControlPayload.Hello hello)) {
            closeAfterError("expected_hello", "first message must be vcrelay:hello");
            return;
        }
        if (hello.protocolVersion() != ControlPayload.RELAY_PROTOCOL_VERSION) {
            closeAfterError("unsupported_protocol", "relay speaks vcrelay protocol " + ControlPayload.RELAY_PROTOCOL_VERSION
                    + ", client sent " + hello.protocolVersion());
            return;
        }
        String server = config.canonicalServer(hello.mcServer());
        if (!SERVER.matcher(server).matches()) {
            closeAfterError("bad_server", "invalid server name");
            return;
        }
        if (!config.allowedServers.isEmpty() && !config.allowedServers.contains(server)) {
            closeAfterError("server_not_allowed", "this relay does not serve " + server);
            return;
        }
        mcServer = server;
        clientVersion = printable(hello.clientVersion(), 64);

        Authenticator.Profile resumed = tokens.redeem(hello.resumeToken(), AddressLimits.key(connection.remoteAddress()));
        if (resumed != null) {
            authenticated(resumed, true);
            return;
        }
        byte[] random = new byte[20];
        RANDOM.nextBytes(random);
        String nonce = HexFormat.of().formatHex(random);
        serverId = MojangHash.relayServerId(authHost, nonce);
        phase = Phase.AWAIT_VERIFY;
        send(new ControlPayload.Challenge(nonce, authHost));
    }

    private void onVerify(ControlPayload payload) {
        if (!(payload instanceof ControlPayload.Verify verify)) {
            closeAfterError("expected_verify", "expected vcrelay:verify");
            return;
        }
        if (!USERNAME.matcher(verify.username()).matches()) {
            closeAfterError("bad_username", "invalid username");
            return;
        }
        if (!loginLimits.tryAcquire(connection.remoteAddress())) {
            closeAfterError("auth_busy", "too many logins from your network, try again in a minute");
            return;
        }
        try {
            Authenticator.Profile profile = authenticator.verify(verify.username(), serverId);
            if (ended || phase != Phase.AWAIT_VERIFY) {
                return;
            }
            authenticated(profile, false);
        } catch (Authenticator.AuthException e) {
            Log.throttled("auth failed for %s from %s: %s", verify.username(), connection.remoteAddress(), e.getMessage());
            closeAfterError("auth_failed", e.getMessage());
        }
    }

    private void authenticated(Authenticator.Profile profile, boolean resumed) {
        uuid = profile.uuid();
        name = profile.name();
        SessionTokens.Issued token = tokens.issue(profile, AddressLimits.key(connection.remoteAddress()));
        phase = Phase.AUTHED;
        leavePending();
        send(new ControlPayload.AuthOk(profile.uuid(), profile.name(), token.token(), token.expiresAtMillis()));
        Log.info("%s (%s) authenticated%s on %s [client %s]", name, uuid, resumed ? " via token" : "", mcServer, clientVersion);
        relay.onAuthenticated(this);
    }

    @Override
    public void onClose(int code, String reason) {
        boolean wasAuthed = uuid != null;
        phase = Phase.CLOSED;
        ended = true;
        outbox.clear();
        outbox.offer(new Out(null, -1, null));
        leavePending();
        if (wasAuthed) {
            relay.onSessionClosed(this);
            Log.info("%s disconnected from control (%d)", name, code);
        }
        onEnd.run();
    }

    static String printable(String raw, int max) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < raw.length() && out.length() < max; i++) {
            char c = raw.charAt(i);
            out.append(c >= 0x20 && c < 0x7f ? c : '?');
        }
        return out.toString();
    }

    private String describe() {
        return name != null ? name : connection.remoteAddress();
    }
}
