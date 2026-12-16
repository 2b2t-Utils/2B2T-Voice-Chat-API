package vcrelay.relay;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

final class SessionTokens {
    record Issued(String token, long expiresAtMillis) {
    }

    private record Entry(Authenticator.Profile profile, String address, long expiresAtMillis) {
    }

    static final int MAX_TOKENS = 20_000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Map<String, Entry> tokens = new HashMap<>();
    private final Map<UUID, String> byPlayer = new HashMap<>();
    private final long ttlMillis;

    SessionTokens(long ttlSeconds) {
        this.ttlMillis = ttlSeconds * 1000L;
    }

    synchronized Issued issue(Authenticator.Profile profile, String address) {
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        long expires = System.currentTimeMillis() + ttlMillis;
        String previous = byPlayer.remove(profile.uuid());
        if (previous != null) {
            tokens.remove(previous);
        }
        if (ttlMillis > 0) {
            if (tokens.size() >= MAX_TOKENS) {
                purgeExpired();
            }
            if (tokens.size() < MAX_TOKENS) {
                tokens.put(token, new Entry(profile, address, expires));
                byPlayer.put(profile.uuid(), token);
            }
        }
        return new Issued(token, expires);
    }

    synchronized Authenticator.Profile redeem(String token, String address) {
        if (token == null) {
            return null;
        }
        Entry entry = tokens.remove(token);
        if (entry == null) {
            return null;
        }
        byPlayer.remove(entry.profile().uuid(), token);
        if (entry.expiresAtMillis() < System.currentTimeMillis() || !entry.address().equals(address)) {
            return null;
        }
        return entry.profile();
    }

    synchronized void purgeExpired() {
        long now = System.currentTimeMillis();
        tokens.entrySet().removeIf(e -> {
            if (e.getValue().expiresAtMillis() < now) {
                byPlayer.remove(e.getValue().profile().uuid(), e.getKey());
                return true;
            }
            return false;
        });
    }

    synchronized int size() {
        return tokens.size();
    }
}
