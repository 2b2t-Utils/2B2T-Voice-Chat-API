package vcrelay.shim;

import vcrelay.codec.ServerName;

import java.util.ArrayList;
import java.util.List;

public final class ServerMatcher {
    private final boolean any;
    private final List<String> exact = new ArrayList<>();
    private final List<String> suffixes = new ArrayList<>();
    private final String description;

    private ServerMatcher(String spec) {
        boolean anyServer = false;
        List<String> parts = new ArrayList<>();
        for (String raw : spec.split(",")) {
            String pattern = raw.trim().toLowerCase(java.util.Locale.ROOT);
            if (pattern.isEmpty()) {
                continue;
            }
            parts.add(pattern);
            if (pattern.equals("*")) {
                anyServer = true;
            } else if (pattern.startsWith("*.")) {
                suffixes.add("." + ServerName.normalize(pattern.substring(2)));
            } else {
                exact.add(ServerName.normalize(pattern));
            }
        }
        this.any = anyServer;
        this.description = String.join(", ", parts);
    }

    public static ServerMatcher parse(String spec) {
        return new ServerMatcher(spec == null ? "" : spec);
    }

    public boolean isEmpty() {
        return !any && exact.isEmpty() && suffixes.isEmpty();
    }

    public boolean matches(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String normalized = ServerName.normalize(host);
        if (any || exact.contains(normalized)) {
            return true;
        }
        for (String suffix : suffixes) {
            if (normalized.endsWith(suffix) && normalized.length() > suffix.length()) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return description;
    }
}
