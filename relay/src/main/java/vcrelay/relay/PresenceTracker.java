package vcrelay.relay;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

final class PresenceTracker implements AutoCloseable {
    private static final int MAX_RECENT_EVENTS = 10_000;
    private static final int MAX_ONLINE = 50_000;
    static final int MAX_TABLIST_BYTES = 2 << 20;
    static final int MAX_FEED_LINE = 4096;

    private record Event(UUID player, boolean join, Instant time) {
    }

    private final boolean enabled;
    private final String baseUrl;
    private final long pollSeconds;
    private final long staleAfterNanos;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private final ScheduledExecutorService poller = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "presence-poll");
        thread.setDaemon(true);
        return thread;
    });

    private volatile Set<UUID> online = Set.of();
    private volatile long lastSnapshotNanos; // 0 = never
    private volatile boolean running;
    private boolean reportedStale = true;
    private boolean pollFailing;
    private final ArrayDeque<Event> recent = new ArrayDeque<>();

    PresenceTracker(RelayConfig config) {
        this.enabled = config.presenceEnabled;
        this.baseUrl = config.presenceUrl.replaceAll("/+$", "");
        this.pollSeconds = config.presencePollSeconds;
        this.staleAfterNanos = TimeUnit.SECONDS.toNanos(config.presenceStaleAfterSeconds);
    }

    void start() {
        if (!enabled) {
            return;
        }
        running = true;
        poller.scheduleWithFixedDelay(this::poll, 0, pollSeconds, TimeUnit.SECONDS);
        Thread.ofVirtual().name("presence-feed").start(this::followFeed);
    }

    boolean enabled() {
        return enabled;
    }

    boolean allows(UUID player) {
        return !enabled || stale() || online.contains(player);
    }

    boolean stale() {
        long last = lastSnapshotNanos;
        return last == 0 || System.nanoTime() - last > staleAfterNanos;
    }

    int onlineCount() {
        return online.size();
    }

    synchronized void applySnapshot(Instant snapshotTime, Collection<UUID> players) {
        Set<UUID> next = new HashSet<>(players);
        for (Event event : recent) {
            if (event.time().isAfter(snapshotTime)) {
                if (event.join()) {
                    next.add(event.player());
                } else {
                    next.remove(event.player());
                }
            }
        }
        for (Iterator<Event> it = recent.iterator(); it.hasNext(); ) {
            if (it.next().time().isBefore(snapshotTime.minusSeconds(300))) {
                it.remove();
            }
        }
        online = Set.copyOf(next);
        lastSnapshotNanos = System.nanoTime();
        if (reportedStale) {
            reportedStale = false;
            Log.info("presence: enforcing, %d players online on 2b2t's main server", next.size());
        }
    }

    synchronized void applyEvent(UUID player, boolean join, Instant time) {
        if (recent.size() >= MAX_RECENT_EVENTS) {
            recent.pollFirst();
        }
        recent.addLast(new Event(player, join, time));
        if (join && online.size() >= MAX_ONLINE) {
            return;
        }
        Set<UUID> next = new HashSet<>(online);
        if (join) {
            next.add(player);
        } else {
            next.remove(player);
        }
        online = Set.copyOf(next);
    }

    synchronized void checkStale() {
        if (enabled && stale() && !reportedStale && lastSnapshotNanos != 0) {
            reportedStale = true;
            Log.warn("presence: 2b2t.vc data is stale, NOT enforcing until it recovers (fail open)");
        }
    }

    private void poll() {
        if (!running) {
            return;
        }
        try {
            HttpFetch.Result response = HttpFetch.get(http, request("/tablist").timeout(Duration.ofSeconds(20)).build(),
                    MAX_TABLIST_BYTES, Duration.ofSeconds(30));
            if (response.status() != 200) {
                throw new IOException("HTTP " + response.status());
            }
            byte[] body = response.body();
            Map<?, ?> json = (Map<?, ?>) MiniJson.parse(new String(body, java.nio.charset.StandardCharsets.UTF_8));
            Instant time = Instant.parse((String) json.get("time"));
            if (time.isBefore(Instant.now().minusNanos(staleAfterNanos))) {
                throw new IOException("tab list snapshot is from " + time + ", too old to trust");
            }
            List<UUID> players = ((List<?>) json.get("players")).stream()
                    .map(entry -> UUID.fromString((String) ((Map<?, ?>) entry).get("uuid")))
                    .toList();
            applySnapshot(time, players);
            if (pollFailing) {
                pollFailing = false;
                Log.info("presence: 2b2t.vc reachable again");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            if (!pollFailing) {
                pollFailing = true;
                Log.warn("presence: can't read 2b2t.vc tab list (%s); keeps retrying, fails open after %d s",
                        e.toString(), TimeUnit.NANOSECONDS.toSeconds(staleAfterNanos));
            }
        }
    }

    private void followFeed() {
        long backoffMs = 5_000;
        while (running) {
            try {
                HttpResponse<java.io.InputStream> response = http.send(
                        request("/feed/connections").header("Accept", "text/event-stream").build(),
                        HttpResponse.BodyHandlers.ofInputStream());
                try (java.io.InputStream in = response.body()) {
                    if (response.statusCode() != 200) {
                        throw new IOException("HTTP " + response.statusCode());
                    }
                    backoffMs = 5_000;
                    String line;
                    while (running && (line = readLine(in)) != null) {
                        if (line.startsWith("data:")) {
                            onFeedData(line.substring(5).trim());
                        }
                    }
                }
            } catch (InterruptedException e) {
                return;
            } catch (Exception e) {
                Log.debug("presence feed: %s", e);
            }
            if (!running) {
                return;
            }
            try {
                Thread.sleep(backoffMs);
            } catch (InterruptedException e) {
                return;
            }
            backoffMs = Math.min(backoffMs * 2, 120_000);
        }
    }

    static String readLine(java.io.InputStream in) throws IOException {
        java.io.ByteArrayOutputStream line = new java.io.ByteArrayOutputStream();
        boolean tooLong = false;
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                return tooLong ? "" : line.toString(java.nio.charset.StandardCharsets.UTF_8).stripTrailing();
            }
            if (line.size() < MAX_FEED_LINE) {
                line.write(b);
            } else {
                tooLong = true;
            }
        }
        return line.size() == 0 ? null : (tooLong ? "" : line.toString(java.nio.charset.StandardCharsets.UTF_8));
    }

    private void onFeedData(String data) {
        try {
            Map<?, ?> json = (Map<?, ?>) MiniJson.parse(data);
            UUID player = UUID.fromString((String) json.get("playerUuid"));
            String kind = (String) json.get("connection");
            Instant now = Instant.now();
            Instant time = json.get("time") instanceof String t ? Instant.parse(t) : now;
            if (time.isAfter(now)) {
                time = now; // a future stamp would outlive every snapshot
            }
            if ("JOIN".equals(kind) || "LEAVE".equals(kind)) {
                applyEvent(player, "JOIN".equals(kind), time);
            }
        } catch (RuntimeException e) {
            Log.debug("presence feed: unreadable event %s", data);
        }
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create(baseUrl + path)).header("User-Agent", "vcrelay").GET();
    }

    @Override
    public void close() {
        running = false;
        poller.shutdownNow();
        http.shutdownNow();
    }
}
