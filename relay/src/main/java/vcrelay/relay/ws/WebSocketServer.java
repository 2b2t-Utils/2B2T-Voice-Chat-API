package vcrelay.relay.ws;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

public final class WebSocketServer implements AutoCloseable {
    static final Logger LOG = Logger.getLogger("vcrelay.ws");
    private static final String GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final int MAX_HEADER_BYTES = 8192;
    private static final int READ_TIMEOUT_MS = 60_000;
    private static final long IDLE_LIMIT_NANOS = TimeUnit.SECONDS.toNanos(45);
    private static final long WRITE_STALL_NANOS = TimeUnit.SECONDS.toNanos(10);

    public interface Handler {
        Listener onOpen(WebSocketConnection connection);
    }

    public interface Listener {
        void onMessage(byte[] message);

        void onClose(int code, String reason);
    }

    private final ServerSocket serverSocket;
    private final String path;
    private final int maxMessageBytes;
    private final boolean trustProxy;
    private final Handler handler;
    private final ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "ws-scheduler");
        t.setDaemon(true);
        return t;
    });
    private final Set<WebSocketConnection> connections = ConcurrentHashMap.newKeySet();
    private volatile boolean running = true;

    public WebSocketServer(InetSocketAddress bind, String path, int maxMessageBytes, boolean trustProxy, Handler handler)
            throws IOException {
        this.serverSocket = new ServerSocket();
        this.serverSocket.setReuseAddress(true);
        this.serverSocket.bind(bind, 256);
        this.path = path;
        this.maxMessageBytes = maxMessageBytes;
        this.trustProxy = trustProxy;
        this.handler = handler;
    }

    public int port() {
        return serverSocket.getLocalPort();
    }

    public void start() {
        Thread.ofPlatform().name("ws-accept").daemon(true).start(this::acceptLoop);
        scheduler.scheduleAtFixedRate(this::heartbeat, 15, 15, TimeUnit.SECONDS);
        scheduler.scheduleAtFixedRate(this::watchdog, 2, 2, TimeUnit.SECONDS);
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket socket = serverSocket.accept();
                workers.submit(() -> handle(socket));
            } catch (IOException e) {
                if (running) {
                    LOG.warning("accept failed: " + e);
                }
            } catch (Error e) {
                LOG.severe("accept loop died: " + e);
                Runtime.getRuntime().halt(70);
            }
        }
    }

    private void watchdog() {
        long now = System.nanoTime();
        for (WebSocketConnection connection : connections) {
            if (connection.writeStalledNanos(now) > WRITE_STALL_NANOS) {
                LOG.info("dropping " + connection.remoteAddress() + ": not reading");
                connection.closeSocket();
            }
        }
    }

    private void heartbeat() {
        long now = System.nanoTime();
        for (WebSocketConnection connection : connections) {
            if (now - connection.lastReceivedNanos > IDLE_LIMIT_NANOS) {
                connection.closeSocket();
                continue;
            }
            workers.submit(() -> {
                try {
                    connection.sendPing();
                } catch (IOException e) {
                    connection.closeSocket();
                }
            });
        }
    }

    private void handle(Socket socket) {
        WebSocketConnection connection = null;
        try (socket) {
            socket.setSoTimeout(10_000);
            socket.setTcpNoDelay(true);
            InputStream in = new BufferedInputStream(socket.getInputStream());
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());

            Request request = readRequest(in);
            if (request == null) {
                respond(out, 400, "Bad Request");
                return;
            }
            if (request.method.equals("GET") && request.path.equals("/healthz")) {
                respond(out, 200, "ok");
                return;
            }
            if (!request.path.equals(path)) {
                respond(out, 404, "Not Found");
                return;
            }
            String key = request.header("sec-websocket-key");
            if (!request.method.equals("GET")
                    || !containsToken(request.header("upgrade"), "websocket")
                    || !containsToken(request.header("connection"), "upgrade")
                    || key == null || !isValidKey(key)) {
                respond(out, 400, "Bad Request");
                return;
            }
            if (request.header("origin") != null) {
                respond(out, 403, "Forbidden");
                return;
            }
            if (!"13".equals(request.header("sec-websocket-version"))) {
                out.write(("HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n"
                        + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                return;
            }
            out.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    + "Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            socket.setSoTimeout(READ_TIMEOUT_MS);

            connection = new WebSocketConnection(socket, out, clientAddress(socket, request), maxMessageBytes, scheduler, workers);
            connections.add(connection);
            Listener listener = handler.onOpen(connection);
            if (listener == null) {
                connection.close(1008, "rejected");
                connection.finishClose();
                return;
            }
            connection.readLoop(in, listener);
        } catch (IOException e) {
            // client went away during the handshake
        } catch (RuntimeException e) {
            LOG.warning("connection handler failed: " + e);
        } finally {
            if (connection != null) {
                connections.remove(connection);
                connection.closeSocket();
            }
        }
    }

    private String clientAddress(Socket socket, Request request) {
        String direct = socket.getInetAddress().getHostAddress();
        if (!trustProxy || !socket.getInetAddress().isLoopbackAddress()) {
            return direct;
        }
        String forwarded = request.header("x-forwarded-for");
        if (forwarded == null || forwarded.isBlank()) {
            return direct;
        }
        String[] parts = forwarded.split(",");
        return parts[parts.length - 1].trim();
    }

    private static boolean containsToken(String header, String token) {
        if (header == null) {
            return false;
        }
        for (String part : header.split(",")) {
            if (part.trim().equalsIgnoreCase(token)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isValidKey(String key) {
        try {
            return Base64.getDecoder().decode(key.trim()).length == 16;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    static String acceptKey(String key) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((key.trim() + GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void respond(OutputStream out, int status, String body) throws IOException {
        byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
        String reason = switch (status) {
            case 200 -> "OK";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            default -> "Bad Request";
        };
        out.write(("HTTP/1.1 " + status + " " + reason + "\r\nContent-Type: text/plain\r\nContent-Length: "
                + bodyBytes.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(bodyBytes);
        out.flush();
    }

    private record Request(String method, String path, Map<String, String> headers) {
        String header(String name) {
            return headers.get(name);
        }
    }

    private static Request readRequest(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int matched = 0;
        while (matched < 4) {
            int b = in.read();
            if (b < 0 || buffer.size() >= MAX_HEADER_BYTES) {
                return null;
            }
            buffer.write(b);
            matched = switch (matched) {
                case 0, 2 -> b == '\r' ? matched + 1 : 0;
                case 1, 3 -> b == '\n' ? matched + 1 : (b == '\r' ? 1 : 0);
                default -> 0;
            };
        }
        String[] lines = buffer.toString(StandardCharsets.ISO_8859_1).split("\r\n");
        if (lines.length == 0) {
            return null;
        }
        String[] requestLine = lines[0].split(" ");
        if (requestLine.length != 3 || !requestLine[2].startsWith("HTTP/1.")) {
            return null;
        }
        String target = requestLine[1];
        int query = target.indexOf('?');
        String path = query >= 0 ? target.substring(0, query) : target;
        Map<String, String> headers = new HashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1).trim();
            headers.merge(name, value, (a, b) -> a + ", " + b);
        }
        return new Request(requestLine[0], path, headers);
    }

    @Override
    public void close() {
        running = false;
        try {
            serverSocket.close();
        } catch (IOException ignored) {
        }
        for (WebSocketConnection connection : connections) {
            connection.closeSocket();
        }
        scheduler.shutdownNow();
        workers.shutdownNow();
    }
}
