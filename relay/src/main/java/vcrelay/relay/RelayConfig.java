package vcrelay.relay;

import vcrelay.codec.AudioCodec;
import vcrelay.codec.ServerName;
import vcrelay.codec.SvcConstants;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

public final class RelayConfig {
    public enum AuthMode { MOJANG, INSECURE_OFFLINE }

    public final String controlBind;
    public final int controlPort;
    public final String controlPath;
    public final boolean trustProxy;
    public final int maxFrameBytes;

    public final String voiceBind;
    public final int voicePort;
    public final String voicePublicHost;
    public final double voiceDistance;
    public final double whisperDistance;
    public final int keepAliveMs;
    public final int mtu;
    public final AudioCodec codec;
    public final boolean allowRecording;

    public final boolean groupsEnabled;
    public final int maxGroupsPerServer;

    public final AuthMode authMode;
    public final long sessionTtlSeconds;
    public final String mojangUrl;
    public final String authRelayHost;
    public final int handshakeTimeoutSeconds;

    public final Set<String> allowedServers;
    public final Map<String, String> serverAliases;

    public final boolean presenceEnabled;
    public final String presenceUrl;
    public final int presencePollSeconds;
    public final int presenceStaleAfterSeconds;

    public final long visibilityMaxAgeMs;
    public final int visibilityMaxEntries;

    public final int sessionsPerIp;
    public final int maxSessions;
    public final int maxPending;
    public final int voiceSessionsPerIp;
    public final int loginsPerAddressPerMinute;
    public final double micPacketsPerSecond;
    public final double controlMessagesPerSecond;
    public final double e2eEntriesPerSecond;

    public final boolean debug;

    private RelayConfig(Properties p) {
        controlBind = str(p, "control.bind", "127.0.0.1");
        controlPort = intRange(p, "control.port", 8080, 0, 65535);
        controlPath = str(p, "control.path", "/v1/control");
        trustProxy = bool(p, "control.trust_proxy", true);
        maxFrameBytes = intRange(p, "control.max_frame_bytes", 65536, 1024, 1024 * 1024);

        voiceBind = str(p, "voice.bind", "0.0.0.0");
        voicePort = intRange(p, "voice.port", SvcConstants.DEFAULT_PORT, 0, 65535);
        voicePublicHost = str(p, "voice.public_host", "");
        voiceDistance = dbl(p, "voice.distance", SvcConstants.DEFAULT_VOICE_DISTANCE, 1, 1_000_000);
        whisperDistance = dbl(p, "voice.whisper_distance", SvcConstants.DEFAULT_WHISPER_DISTANCE, 1, 1_000_000);
        keepAliveMs = intRange(p, "voice.keep_alive_ms", SvcConstants.DEFAULT_KEEP_ALIVE_MS, 100, 60_000);
        mtu = intRange(p, "voice.mtu", SvcConstants.MAX_OPUS_PAYLOAD, 512, 2048);
        codec = parseCodec(str(p, "voice.codec", "VOIP"));
        allowRecording = bool(p, "voice.allow_recording", false);

        groupsEnabled = bool(p, "groups.enabled", false);
        maxGroupsPerServer = intRange(p, "groups.max_per_server", 256, 0, 100_000);

        authMode = parseAuth(str(p, "auth.mode", "mojang"));
        sessionTtlSeconds = intRange(p, "auth.session_ttl_seconds", 600, 0, 30 * 86400);
        mojangUrl = str(p, "auth.mojang_url", "https://sessionserver.mojang.com/session/minecraft/hasJoined");
        authRelayHost = str(p, "auth.relay_host", "");
        handshakeTimeoutSeconds = intRange(p, "auth.handshake_timeout_seconds", 20, 1, 300);

        Map<String, String> aliases = new HashMap<>();
        for (String pair : str(p, "servers.aliases", "").split(",")) {
            if (pair.isBlank()) {
                continue;
            }
            int eq = pair.indexOf('=');
            if (eq <= 0 || eq == pair.length() - 1) {
                throw new IllegalArgumentException("servers.aliases entries look like alias=canonical, got: " + pair.trim());
            }
            aliases.put(normalizeServer(pair.substring(0, eq)), normalizeServer(pair.substring(eq + 1)));
        }
        serverAliases = Map.copyOf(aliases);

        String allowed = str(p, "servers.allowed", "");
        allowedServers = allowed.isBlank() ? Set.of() : Arrays.stream(allowed.split(","))
                .map(s -> normalizeServer(s.trim()))
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());

        presenceEnabled = bool(p, "presence.enabled", false);
        presenceUrl = str(p, "presence.url", "https://api.2b2t.vc");
        presencePollSeconds = intRange(p, "presence.poll_seconds", 60, 1, 3600);
        presenceStaleAfterSeconds = intRange(p, "presence.stale_after_seconds", 300, 1, 86_400);

        visibilityMaxAgeMs = intRange(p, "visibility.max_age_ms", 2000, 250, 60_000);
        visibilityMaxEntries = intRange(p, "visibility.max_entries", 256, 1, 512);

        sessionsPerIp = intRange(p, "limits.sessions_per_ip", 4, 1, 10_000);
        maxSessions = intRange(p, "limits.max_sessions", 1000, 1, 1_000_000);
        maxPending = intRange(p, "limits.max_pending", 200, 1, 1_000_000);
        voiceSessionsPerIp = intRange(p, "limits.voice_sessions_per_ip", 4, 1, 10_000);
        loginsPerAddressPerMinute = intRange(p, "limits.logins_per_address_per_minute", 6, 1, 10_000);
        micPacketsPerSecond = dbl(p, "limits.mic_packets_per_second", 75, 1, 10_000);
        controlMessagesPerSecond = dbl(p, "limits.control_messages_per_second", 40, 1, 10_000);
        e2eEntriesPerSecond = dbl(p, "limits.e2e_entries_per_second", 100, 1, 10_000);

        debug = bool(p, "log.debug", false);
    }

    public static RelayConfig fromProperties(Properties properties) {
        return new RelayConfig(properties);
    }

    public static RelayConfig load(Path file) throws IOException {
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        return new RelayConfig(properties);
    }

    public void validateForProduction() {
        if (voicePublicHost.isBlank()) {
            throw new IllegalArgumentException("voice.public_host must be set (the host:port clients use for UDP)");
        }
        if (voicePort == 0 || controlPort == 0) {
            throw new IllegalArgumentException("control.port and voice.port must be fixed in production");
        }
    }

    public String canonicalServer(String raw) {
        String normalized = normalizeServer(raw);
        return serverAliases.getOrDefault(normalized, normalized);
    }

    public static String normalizeServer(String raw) {
        return ServerName.normalize(raw);
    }

    private static AuthMode parseAuth(String value) {
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "mojang" -> AuthMode.MOJANG;
            case "insecure_offline" -> AuthMode.INSECURE_OFFLINE;
            default -> throw new IllegalArgumentException("auth.mode must be mojang or insecure_offline");
        };
    }

    private static AudioCodec parseCodec(String value) {
        try {
            return AudioCodec.valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("voice.codec must be one of VOIP, AUDIO, RESTRICTED_LOWDELAY");
        }
    }

    private static String str(Properties p, String key, String def) {
        String value = p.getProperty(key);
        return value == null ? def : value.trim();
    }

    private static boolean bool(Properties p, String key, boolean def) {
        String value = p.getProperty(key);
        if (value == null || value.isBlank()) {
            return def;
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "true", "yes", "on", "1" -> true;
            case "false", "no", "off", "0" -> false;
            default -> throw new IllegalArgumentException(key + " must be true or false");
        };
    }

    private static int intRange(Properties p, String key, int def, int min, int max) {
        String value = p.getProperty(key);
        if (value == null || value.isBlank()) {
            return def;
        }
        try {
            int parsed = Integer.parseInt(value.trim());
            if (parsed < min || parsed > max) {
                throw new IllegalArgumentException(key + " must be between " + min + " and " + max);
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be an integer");
        }
    }

    private static double dbl(Properties p, String key, double def, double min, double max) {
        String value = p.getProperty(key);
        if (value == null || value.isBlank()) {
            return def;
        }
        try {
            double parsed = Double.parseDouble(value.trim());
            if (!(parsed >= min && parsed <= max)) {
                throw new IllegalArgumentException(key + " must be between " + min + " and " + max);
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a number");
        }
    }
}
