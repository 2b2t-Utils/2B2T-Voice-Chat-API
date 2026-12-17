package vcrelay.relay;

import vcrelay.relay.ws.WebSocketServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class RelayServer implements AutoCloseable {
    private final RelayConfig config;
    private final Relay relay;
    private final VoiceServer voice;
    private final WebSocketServer control;
    private final SessionTokens tokens;
    private final Authenticator authenticator;
    private final Map<String, Integer> sessionsPerIp = new ConcurrentHashMap<>();
    private final java.util.concurrent.atomic.AtomicInteger sessions = new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicInteger pending = new java.util.concurrent.atomic.AtomicInteger(); // connected, not logged in yet
    private final AddressLimits loginLimits;
    private final ScheduledExecutorService ticker = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "relay-ticker");
        t.setDaemon(true);
        return t;
    });

    private final PresenceTracker presence;
    private final String authHost;

    public String authHost() {
        return authHost;
    }

    private RelayServer(RelayConfig config, Authenticator authenticator) throws IOException {
        this.config = config;
        this.authenticator = authenticator;
        this.tokens = new SessionTokens(config.sessionTtlSeconds);
        this.loginLimits = new AddressLimits(config.loginsPerAddressPerMinute / 60.0, config.loginsPerAddressPerMinute);
        this.presence = new PresenceTracker(config);
        this.relay = new Relay(config, presence::allows);
        this.voice = new VoiceServer(new InetSocketAddress(config.voiceBind, config.voicePort), relay);
        String publicHost = config.voicePublicHost.isBlank()
                ? hostForClients(config.voiceBind) + ":" + voice.port()
                : config.voicePublicHost;
        relay.setVoiceEndpoint(publicHost, voice.port());
        this.authHost = vcrelay.codec.ServerName.normalize(config.authRelayHost.isBlank() ? publicHost : config.authRelayHost);
        this.control = new WebSocketServer(new InetSocketAddress(config.controlBind, config.controlPort),
                config.controlPath, config.maxFrameBytes, config.trustProxy, connection -> {
            String ip = AddressLimits.key(connection.remoteAddress()); // IPv6: one /64 counts as one address
            int count = sessionsPerIp.merge(ip, 1, Integer::sum);
            int total = sessions.incrementAndGet();
            Runnable release = () -> {
                sessions.decrementAndGet();
                sessionsPerIp.computeIfPresent(ip, (k, v) -> v <= 1 ? null : v - 1);
            };
            if (count > config.sessionsPerIp) {
                release.run();
                Log.throttled("rejecting %s: too many sessions from this address", ip);
                return null;
            }
            if (total > config.maxSessions) {
                release.run();
                Log.throttled("rejecting %s: relay full (%d sessions)", ip, config.maxSessions);
                return null;
            }
            if (pending.incrementAndGet() > config.maxPending) {
                pending.decrementAndGet();
                release.run();
                Log.throttled("rejecting %s: %d connections are still logging in", ip, config.maxPending);
                return null;
            }
            return new ControlSession(relay, config, connection, this.authenticator, tokens, authHost, loginLimits, release,
                    pending::decrementAndGet);
        });
    }

    public static RelayServer start(RelayConfig config, Authenticator authenticatorOverride) throws IOException {
        Authenticator authenticator = authenticatorOverride != null ? authenticatorOverride
                : switch (config.authMode) {
                    case MOJANG -> new MojangAuthenticator(config.mojangUrl);
                    case INSECURE_OFFLINE -> new OfflineAuthenticator();
                };
        RelayServer server = new RelayServer(config, authenticator);
        server.presence.start();
        server.voice.start();
        server.control.start();
        server.ticker.scheduleAtFixedRate(server::keepAliveTick, config.keepAliveMs, config.keepAliveMs, TimeUnit.MILLISECONDS);
        server.ticker.scheduleAtFixedRate(server::stateTick, 1000, 1000, TimeUnit.MILLISECONDS);
        server.ticker.scheduleAtFixedRate(server::statsTick, 5, 5, TimeUnit.MINUTES);
        return server;
    }

    private void keepAliveTick() {
        try {
            voice.send(relay.tickKeepAlive());
        } catch (RuntimeException e) {
            Log.error("keep-alive tick failed", e);
        } catch (Error e) {
            fatal("keep-alive tick", e);
        }
    }

    private void stateTick() {
        try {
            presence.checkStale();
            relay.tickStates();
            tokens.purgeExpired();
        } catch (RuntimeException e) {
            Log.error("state tick failed", e);
        } catch (Error e) {
            fatal("state tick", e);
        }
    }

    static void fatal(String where, Error e) {
        Log.error(where + " died; exiting so the service restarts", e);
        Runtime.getRuntime().halt(70);
    }

    private void statsTick() {
        try {
            Relay.Stats stats = relay.stats();
            Log.info("stats: %d players (%d on voice), %d servers, %d groups; udp rx=%d tx=%d dropped=%d replayed=%d over-budget=%d; e2e fwd=%d dropped=%d%s",
                    stats.players(), stats.voiceConnected(), stats.scopes(), stats.groups(),
                    voice.received.get(), voice.sent.get(), voice.dropped.get(), relay.replayed.get(), relay.overBudget.get(),
                    relay.e2eForwarded.get(), relay.e2eDropped.get(),
                    !presence.enabled() ? "" : presence.stale() ? "; presence: stale, not enforcing"
                            : "; presence: " + presence.onlineCount() + " on 2b2t");
        } catch (RuntimeException e) {
            Log.error("stats tick failed", e);
        }
    }

    private static String hostForClients(String bind) {
        return bind.equals("0.0.0.0") || bind.equals("::") ? "127.0.0.1" : bind;
    }

    public int controlPort() {
        return control.port();
    }

    public int voicePort() {
        return voice.port();
    }

    public RelayConfig config() {
        return config;
    }

    @Override
    public void close() {
        ticker.shutdownNow();
        presence.close();
        control.close();
        voice.close();
    }
}
