package vcrelay.shim;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;

public final class ShimConfig {
    public static final String FILE_NAME = "vcrelay-shim.properties";
    public static final String DEFAULT_RELAY_RESOURCE = "/vcrelay-default-relay.txt";
    public static final String DEFAULT_RELAY_URL = readDefaultRelay();

    static final String DEFAULT_FILE = """
            # vcrelay shim: tunnels Simple Voice Chat through a vcrelay server, for Minecraft servers that don't run
            # Simple Voice Chat themselves (e.g. 2b2t). On every other server, SVC behaves exactly as normal.

            # Master switch.
            enabled=true

            # The relay's control endpoint, e.g. wss://vc.example.com/v1/control (ask whoever runs your relay).
            # Left empty, the relay built into this jar is used, if it has one (to switch the shim off: enabled=false).
            relay_url=%s

            # Servers to tunnel voice chat on, comma separated. "*.2b2t.org" means subdomains, "*" means every server.
            # Never list a server that runs Simple Voice Chat itself.
            servers=2b2t.org, *.2b2t.org

            # Plain ws:// sends your voice encryption key unencrypted. Only allowed for localhost unless set to true.
            allow_insecure=false
            """;

    public final boolean enabled;
    public final URI relayUrl;
    public final ServerMatcher servers;
    public final boolean allowInsecure;
    private final String problem;

    private ShimConfig(Properties p, String defaultRelay) {
        enabled = bool(p.getProperty("enabled"), true);
        allowInsecure = bool(p.getProperty("allow_insecure"), false);
        servers = ServerMatcher.parse(p.getProperty("servers", "2b2t.org, *.2b2t.org"));

        String rawUrl = p.getProperty("relay_url", "").trim();
        if (rawUrl.isEmpty()) {
            rawUrl = defaultRelay;
        }
        URI parsed = null;
        String issue = null;
        if (!enabled) {
            issue = "disabled in " + FILE_NAME;
        } else if (rawUrl.isEmpty()) {
            issue = "relay_url is not set in " + FILE_NAME;
        } else {
            try {
                parsed = new URI(rawUrl);
                issue = checkUrl(parsed, allowInsecure);
            } catch (URISyntaxException e) {
                issue = "relay_url is not a valid URL: " + e.getMessage();
            }
            if (issue != null) {
                parsed = null;
            }
        }
        if (issue == null && servers.isEmpty()) {
            issue = "servers is empty in " + FILE_NAME;
        }
        relayUrl = parsed;
        problem = issue;
    }

    private static String checkUrl(URI url, boolean allowInsecure) {
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        if (url.getHost() == null || url.getHost().isEmpty()) {
            return "relay_url has no host";
        }
        if (scheme.equals("wss")) {
            return null;
        }
        if (scheme.equals("ws")) {
            String host = url.getHost().toLowerCase(Locale.ROOT);
            boolean loopback = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]") || host.equals("::1");
            return loopback || allowInsecure ? null
                    : "relay_url uses ws:// (unencrypted) for a non-local host; use wss:// or set allow_insecure=true";
        }
        return "relay_url must start with wss:// (or ws:// for local testing)";
    }

    private static boolean bool(String value, boolean fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "true", "yes", "on", "1" -> true;
            case "false", "no", "off", "0" -> false;
            default -> fallback;
        };
    }

    private static String readDefaultRelay() {
        return readDefaultRelay(ShimConfig.class.getResource("ShimConfig.class"));
    }

    static String readDefaultRelay(java.net.URL classUrl) {
        if (classUrl == null) {
            return "";
        }
        String self = classUrl.toString();
        String suffix = ShimConfig.class.getName().replace('.', '/') + ".class";
        if (!self.endsWith(suffix)) {
            return "";
        }
        try (InputStream in = java.net.URI.create(self.substring(0, self.length() - suffix.length())
                + DEFAULT_RELAY_RESOURCE.substring(1)).toURL().openStream()) {
            String line = new String(in.readNBytes(512), StandardCharsets.UTF_8).strip();
            int newline = line.indexOf('\n');
            return (newline >= 0 ? line.substring(0, newline) : line).strip();
        } catch (IOException | IllegalArgumentException e) {
            return "";
        }
    }

    static String defaultFile() {
        return defaultFile(DEFAULT_RELAY_URL);
    }

    static String defaultFile(String defaultRelay) {
        return DEFAULT_FILE.formatted(defaultRelay);
    }

    public static ShimConfig fromProperties(Properties properties) {
        return new ShimConfig(properties, DEFAULT_RELAY_URL);
    }

    static ShimConfig fromProperties(Properties properties, String defaultRelay) {
        return new ShimConfig(properties, defaultRelay);
    }

    public static ShimConfig load(Path file) throws IOException {
        if (!Files.exists(file)) {
            Files.createDirectories(file.toAbsolutePath().getParent());
            Files.writeString(file, defaultFile(), StandardCharsets.UTF_8);
        }
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        return new ShimConfig(properties, DEFAULT_RELAY_URL);
    }

    public static ShimConfig off(String why) {
        Properties p = new Properties();
        p.setProperty("enabled", "false");
        ShimConfig base = new ShimConfig(p, "");
        return new ShimConfig(base, why);
    }

    private ShimConfig(ShimConfig base, String problem) {
        this.enabled = false;
        this.relayUrl = null;
        this.servers = base.servers;
        this.allowInsecure = base.allowInsecure;
        this.problem = problem;
    }

    public String problem() {
        return problem;
    }

    public boolean usable() {
        return problem == null;
    }
}
