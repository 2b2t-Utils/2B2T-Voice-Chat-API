package vcrelay.relay;

import vcrelay.codec.SvcConstants;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;

public final class Main {
    private Main() {
    }

    public static void main(String[] args) throws Exception {
        Path configPath = Path.of(args.length > 0 ? args[0] : "relay.properties");
        if (!Files.isRegularFile(configPath)) {
            System.err.println("config file not found: " + configPath.toAbsolutePath());
            System.err.println("copy deploy/relay.properties.example and edit it");
            System.exit(2);
        }
        RelayConfig config;
        try {
            config = RelayConfig.load(configPath);
            config.validateForProduction();
        } catch (IllegalArgumentException e) {
            System.err.println("bad config: " + e.getMessage());
            System.exit(2);
            return;
        }
        Log.setup(config.debug);
        if (config.authMode == RelayConfig.AuthMode.INSECURE_OFFLINE) {
            Log.warn("!!! auth.mode=insecure_offline: anyone can claim any username and listen as them. TESTING ONLY !!!");
        }

        RelayServer server = RelayServer.start(config, null);
        CountDownLatch stopped = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            Log.info("shutting down");
            server.close();
            stopped.countDown();
        }, "shutdown"));

        Log.info("vcrelay up: control ws on %s:%d%s, voice udp on %s:%d (clients told %s), svc compat %d, auth %s",
                config.controlBind, server.controlPort(), config.controlPath, config.voiceBind, server.voicePort(),
                config.voicePublicHost, SvcConstants.COMPATIBILITY_VERSION, config.authMode);
        Log.info("players must use relay_url=wss://%s%s (Mojang auth is bound to the name %s)",
                server.authHost(), config.controlPath, server.authHost());
        if (config.presenceEnabled) {
            Log.info("presence check: voice only for players on 2b2t's main server per %s/tablist (fail open after %d s)",
                    config.presenceUrl, config.presenceStaleAfterSeconds);
        }
        if (!config.allowedServers.isEmpty()) {
            Log.info("serving mc servers: %s%s", config.allowedServers,
                    config.serverAliases.isEmpty() ? "" : " (aliases " + config.serverAliases + ")");
        }
        stopped.await();
    }
}
