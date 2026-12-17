package vcrelay.relay;

import vcrelay.codec.CodecException;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.Secret;
import vcrelay.codec.SvcConstants;
import vcrelay.codec.VoiceFrame;
import vcrelay.codec.VoicePacket;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

final class FakeClient implements AutoCloseable {
    static final long TIMEOUT_MS = 3000;

    final String name;
    UUID uuid;
    String resumeToken;
    final LinkedBlockingQueue<ControlPayload> control;
    final LinkedBlockingQueue<VoicePacket> voice = new LinkedBlockingQueue<>();
    volatile boolean echoKeepAlives = true;
    volatile int closedWithCode = -1;

    private final WebSocket ws;
    private DatagramSocket udp;
    private InetSocketAddress voiceAddress;
    private Secret secret;

    private FakeClient(String name, WebSocket ws, LinkedBlockingQueue<ControlPayload> control) {
        this.name = name;
        this.ws = ws;
        this.control = control;
    }

    static FakeClient open(int controlPort, String path, String name) throws Exception {
        LinkedBlockingQueue<ControlPayload> inbox = new LinkedBlockingQueue<>();
        FakeClient[] self = new FakeClient[1];
        WebSocket.Listener listener = new WebSocket.Listener() {
            private final ByteArrayOutputStream partial = new ByteArrayOutputStream();

            @Override
            public CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
                byte[] chunk = new byte[data.remaining()];
                data.get(chunk);
                partial.writeBytes(chunk);
                if (last) {
                    inbox.add(ControlPayload.decodeFrame(partial.toByteArray()));
                    partial.reset();
                }
                webSocket.request(1);
                return null;
            }

            @Override
            public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
                if (self[0] != null) {
                    self[0].closedWithCode = statusCode;
                }
                return null;
            }
        };
        WebSocket ws = HttpClient.newHttpClient().newWebSocketBuilder()
                .buildAsync(URI.create("ws://127.0.0.1:" + controlPort + path), listener)
                .get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
        FakeClient client = new FakeClient(name, ws, inbox);
        self[0] = client;
        return client;
    }

    static FakeClient login(int controlPort, String path, String name, String server) throws Exception {
        FakeClient client = open(controlPort, path, name);
        client.send(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "fake/1", server, null));
        client.expect(ControlPayload.Challenge.class);
        client.send(new ControlPayload.Verify(name));
        ControlPayload.AuthOk ok = client.expect(ControlPayload.AuthOk.class);
        client.uuid = ok.player();
        client.resumeToken = ok.resumeToken();
        return client;
    }

    void send(ControlPayload payload) throws Exception {
        ws.sendBinary(ByteBuffer.wrap(ControlPayload.encodeFrame(payload)), true).get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
    }

    <T extends ControlPayload> T expect(Class<T> type) throws InterruptedException {
        long deadline = System.currentTimeMillis() + TIMEOUT_MS;
        List<ControlPayload> skipped = new ArrayList<>();
        while (true) {
            long left = deadline - System.currentTimeMillis();
            ControlPayload next = left > 0 ? control.poll(left, TimeUnit.MILLISECONDS) : null;
            if (next == null) {
                throw new AssertionError(name + ": no " + type.getSimpleName() + " within " + TIMEOUT_MS + " ms (skipped " + skipped + ")");
            }
            if (type.isInstance(next)) {
                return type.cast(next);
            }
            skipped.add(next);
        }
    }

    void expectNo(Class<? extends ControlPayload> type, long millis) throws InterruptedException {
        long deadline = System.currentTimeMillis() + millis;
        long left;
        while ((left = deadline - System.currentTimeMillis()) > 0) {
            ControlPayload next = control.poll(left, TimeUnit.MILLISECONDS);
            if (type.isInstance(next)) {
                throw new AssertionError(name + " got a " + type.getSimpleName() + " it should not: " + next);
            }
        }
    }

    vcrelay.codec.PlayerState expectState(UUID player, java.util.function.Predicate<vcrelay.codec.PlayerState> test)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + TIMEOUT_MS;
        while (System.currentTimeMillis() < deadline) {
            ControlPayload next = control.poll(deadline - System.currentTimeMillis(), TimeUnit.MILLISECONDS);
            if (next instanceof ControlPayload.State state && state.state().uuid().equals(player) && test.test(state.state())) {
                return state.state();
            }
            if (next instanceof ControlPayload.States states) {
                for (vcrelay.codec.PlayerState s : states.states()) {
                    if (s.uuid().equals(player) && test.test(s)) {
                        return s;
                    }
                }
            }
        }
        throw new AssertionError(name + ": no matching state for " + player);
    }

    ControlPayload.SecretInfo prepareVoice() throws Exception {
        send(new ControlPayload.RequestSecret(SvcConstants.COMPATIBILITY_VERSION));
        ControlPayload.SecretInfo info = expect(ControlPayload.SecretInfo.class);
        secret = info.secret();
        URI uri = new URI("voicechat://" + info.voiceHost());
        voiceAddress = new InetSocketAddress(uri.getHost(), uri.getPort() > 0 ? uri.getPort() : info.serverPort());
        if (udp == null) {
            udp = new DatagramSocket();
            Thread.ofVirtual().start(this::udpLoop);
        }
        return info;
    }

    ControlPayload.SecretInfo connectVoice() throws Exception {
        ControlPayload.SecretInfo info = prepareVoice();
        sendVoice(new VoicePacket.Authenticate(uuid, secret));
        expectVoice(VoicePacket.AuthenticateAck.class);
        sendVoice(new VoicePacket.ConnectionCheck());
        expectVoice(VoicePacket.ConnectionCheckAck.class);
        return info;
    }

    private void udpLoop() {
        byte[] buffer = new byte[4096];
        while (!udp.isClosed()) {
            try {
                DatagramPacket datagram = new DatagramPacket(buffer, buffer.length);
                udp.receive(datagram);
                VoicePacket packet = VoiceFrame.decodeClientBound(secret, datagram.getData(), datagram.getOffset(), datagram.getLength());
                if (packet instanceof VoicePacket.KeepAlive && echoKeepAlives) {
                    sendVoice(new VoicePacket.KeepAlive());
                }
                voice.add(packet);
            } catch (SocketException e) {
                return;
            } catch (CodecException e) {
                voice.add(new VoicePacket.Ping(new UUID(0, 0), -1)); // marker: undecodable datagram
            } catch (Exception e) {
                return;
            }
        }
    }

    byte[] lastDatagram;

    void sendVoice(VoicePacket packet) throws Exception {
        byte[] data = VoiceFrame.encodeServerBound(uuid, secret, packet);
        lastDatagram = data;
        udp.send(new DatagramPacket(data, data.length, voiceAddress));
    }

    void replayLast() throws Exception {
        udp.send(new DatagramPacket(lastDatagram, lastDatagram.length, voiceAddress));
    }

    void mic(byte[] opus, long sequence, boolean whisper) throws Exception {
        sendVoice(new VoicePacket.Mic(opus, sequence, whisper));
    }

    void sees(Object... uuidDistancePairs) throws Exception {
        List<ControlPayload.Seen> seen = new ArrayList<>();
        for (int i = 0; i < uuidDistancePairs.length; i += 2) {
            seen.add(new ControlPayload.Seen((UUID) uuidDistancePairs[i], ((Number) uuidDistancePairs[i + 1]).floatValue()));
        }
        send(new ControlPayload.Visible(seen));
    }

    <T extends VoicePacket> T expectVoice(Class<T> type) throws InterruptedException {
        long deadline = System.currentTimeMillis() + TIMEOUT_MS;
        while (true) {
            long left = deadline - System.currentTimeMillis();
            VoicePacket next = left > 0 ? voice.poll(left, TimeUnit.MILLISECONDS) : null;
            if (next == null) {
                throw new AssertionError(name + ": no " + type.getSimpleName() + " within " + TIMEOUT_MS + " ms");
            }
            if (type.isInstance(next)) {
                return type.cast(next);
            }
        }
    }

    void expectSilence(long millis) throws InterruptedException {
        long deadline = System.currentTimeMillis() + millis;
        while (true) {
            long left = deadline - System.currentTimeMillis();
            if (left <= 0) {
                return;
            }
            VoicePacket next = voice.poll(left, TimeUnit.MILLISECONDS);
            if (next instanceof VoicePacket.PlayerSound || next instanceof VoicePacket.GroupSound
                    || next instanceof VoicePacket.LocationSound) {
                throw new AssertionError(name + " heard audio it should not: " + next.getClass().getSimpleName());
            }
        }
    }

    List<VoicePacket> collectVoice(long millis) throws InterruptedException {
        List<VoicePacket> received = new ArrayList<>();
        long deadline = System.currentTimeMillis() + millis;
        long left;
        while ((left = deadline - System.currentTimeMillis()) > 0) {
            VoicePacket next = voice.poll(left, TimeUnit.MILLISECONDS);
            if (next != null) {
                received.add(next);
            }
        }
        return received;
    }

    Secret secret() {
        return secret;
    }

    void drainVoice() {
        voice.clear();
    }

    @Override
    public void close() {
        try {
            ws.sendClose(WebSocket.NORMAL_CLOSURE, "bye").get(1, TimeUnit.SECONDS);
        } catch (Exception ignored) {
            ws.abort();
        }
        if (udp != null) {
            udp.close();
        }
    }
}
