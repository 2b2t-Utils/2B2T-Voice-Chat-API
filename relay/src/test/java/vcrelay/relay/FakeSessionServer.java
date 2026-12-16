package vcrelay.relay;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

public final class FakeSessionServer implements AutoCloseable {
    private final HttpServer http;
    private final Map<String, UUID> accounts;
    private final Map<String, String> joined = new ConcurrentHashMap<>();
    public final List<String> queries = new CopyOnWriteArrayList<>();

    public FakeSessionServer(Map<String, UUID> accounts) throws IOException {
        this.accounts = accounts;
        this.http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/session/minecraft/hasJoined", exchange -> {
            Map<String, String> query = new HashMap<>();
            for (String part : exchange.getRequestURI().getRawQuery().split("&")) {
                String[] kv = part.split("=", 2);
                query.put(kv[0], URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
            }
            String username = query.get("username");
            String serverId = query.get("serverId");
            queries.add(username + " " + serverId);
            UUID uuid = accounts.get(username);
            if (uuid != null && serverId.equals(joined.get(username.toLowerCase(Locale.ROOT)))) {
                byte[] body = ("{\"properties\":[{\"name\":\"textures\",\"value\":\"e30=\"}],\"id\":\""
                        + uuid.toString().replace("-", "") + "\",\"name\":\"" + username + "\"}").getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            } else {
                exchange.sendResponseHeaders(204, -1);
            }
            exchange.close();
        });
        http.start();
    }

    public String url() {
        return "http://127.0.0.1:" + http.getAddress().getPort() + "/session/minecraft/hasJoined";
    }

    public void join(String username, String serverId) {
        joined.put(username.toLowerCase(Locale.ROOT), serverId);
    }

    @Override
    public void close() {
        http.stop(0);
    }
}
