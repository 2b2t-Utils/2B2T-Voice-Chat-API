package vcrelay.relay;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

final class MojangAuthenticator implements Authenticator {
    private static final Pattern UUID_HEX = Pattern.compile("[0-9a-fA-F]{32}");

    private final String hasJoinedUrl;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    static final double VERIFY_PER_SECOND = 10;
    static final double VERIFY_BURST = 30;
    static final int VERIFY_CONCURRENT = 8;

    private final RateLimiter verifyRate;
    private final java.util.concurrent.Semaphore verifySlots;

    MojangAuthenticator(String hasJoinedUrl) {
        this(hasJoinedUrl, VERIFY_PER_SECOND, VERIFY_BURST, VERIFY_CONCURRENT);
    }

    MojangAuthenticator(String hasJoinedUrl, double perSecond, double burst, int concurrent) {
        this.hasJoinedUrl = hasJoinedUrl;
        this.verifyRate = new RateLimiter(perSecond, burst);
        this.verifySlots = new java.util.concurrent.Semaphore(concurrent);
    }

    @Override
    public Profile verify(String username, String serverId) throws AuthException {
        if (!verifyRate.tryAcquire()) {
            throw new AuthException("relay is busy, try again shortly");
        }
        boolean slot;
        try {
            slot = verifySlots.tryAcquire(5, java.util.concurrent.TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AuthException("interrupted", e);
        }
        if (!slot) {
            throw new AuthException("relay is busy, try again shortly");
        }
        try {
            return query(username, serverId);
        } finally {
            verifySlots.release();
        }
    }

    private Profile query(String username, String serverId) throws AuthException {
        String url = hasJoinedUrl
                + "?username=" + URLEncoder.encode(username, StandardCharsets.UTF_8)
                + "&serverId=" + URLEncoder.encode(serverId, StandardCharsets.UTF_8);
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(8))
                .header("User-Agent", "vcrelay/0.1")
                .GET()
                .build();
        HttpFetch.Result response;
        try {
            response = HttpFetch.get(http, request, 64 * 1024, Duration.ofSeconds(10));
        } catch (IOException e) {
            throw new AuthException("session server unreachable", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AuthException("interrupted", e);
        }
        String body = new String(response.body(), StandardCharsets.UTF_8);
        if (response.status() == 204 || (response.status() == 200 && body.isBlank())) {
            throw new AuthException("no session found; the client must call joinServer with the challenge first");
        }
        if (response.status() != 200) {
            throw new AuthException("session server returned HTTP " + response.status());
        }
        return parseProfile(body, username);
    }

    static Profile parseProfile(String json, String expectedName) throws AuthException {
        Object parsed;
        try {
            parsed = MiniJson.parse(json);
        } catch (IllegalArgumentException e) {
            throw new AuthException("malformed session server response", e);
        }
        if (!(parsed instanceof Map<?, ?> map)
                || !(map.get("id") instanceof String id)
                || !(map.get("name") instanceof String name)) {
            throw new AuthException("session server response missing id/name");
        }
        if (!UUID_HEX.matcher(id).matches()) {
            throw new AuthException("session server returned a malformed uuid");
        }
        if (!name.equalsIgnoreCase(expectedName)) {
            throw new AuthException("session server returned a different player");
        }
        return new Profile(undashed(id), name);
    }

    static UUID undashed(String hex) {
        return new UUID(Long.parseUnsignedLong(hex.substring(0, 16), 16), Long.parseUnsignedLong(hex.substring(16), 16));
    }
}
