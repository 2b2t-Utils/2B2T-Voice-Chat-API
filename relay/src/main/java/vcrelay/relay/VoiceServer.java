package vcrelay.relay;

import vcrelay.codec.CodecException;
import vcrelay.codec.Secret;
import vcrelay.codec.VoiceFrame;
import vcrelay.codec.VoicePacket;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

final class VoiceServer implements AutoCloseable {
    private final DatagramSocket socket;
    private final Relay relay;
    final AtomicLong received = new AtomicLong();
    final AtomicLong dropped = new AtomicLong();
    final AtomicLong sent = new AtomicLong();

    VoiceServer(InetSocketAddress bind, Relay relay) throws IOException {
        this.relay = relay;
        this.socket = new DatagramSocket(null);
        this.socket.setReceiveBufferSize(4 * 1024 * 1024);
        this.socket.setSendBufferSize(4 * 1024 * 1024);
        this.socket.bind(bind);
    }

    int port() {
        return socket.getLocalPort();
    }

    void start() {
        Thread.ofPlatform().name("voice-udp").daemon(true).start(this::receiveLoop);
    }

    private void receiveLoop() {
        byte[] buffer = new byte[4096];
        DatagramPacket datagram = new DatagramPacket(buffer, buffer.length);
        while (!socket.isClosed()) {
            try {
                datagram.setLength(buffer.length);
                socket.receive(datagram);
                received.incrementAndGet();
                handle(datagram);
            } catch (IOException e) {
                if (!socket.isClosed()) {
                    Log.warn("udp receive failed: %s", e);
                }
            } catch (RuntimeException e) {
                Log.error("udp handler failed", e);
            } catch (Error e) {
                RelayServer.fatal("udp receive loop", e);
            }
        }
    }

    private void handle(DatagramPacket datagram) {
        VoiceFrame.ServerBound frame;
        try {
            frame = VoiceFrame.parseServerBound(datagram.getData(), datagram.getOffset(), datagram.getLength());
        } catch (CodecException e) {
            dropped.incrementAndGet();
            return;
        }
        Secret secret = relay.secretFor(frame.player());
        if (secret == null) {
            dropped.incrementAndGet();
            return;
        }
        VoicePacket packet;
        try {
            packet = VoiceFrame.open(secret, frame.ciphertext());
        } catch (CodecException e) {
            dropped.incrementAndGet();
            return;
        }
        SocketAddress from = datagram.getSocketAddress();
        send(relay.onVoicePacket(frame.player(), secret, packet, from, frame.ciphertext()));
    }

    void send(List<Relay.Outgoing> outgoing) {
        for (Relay.Outgoing out : outgoing) {
            try {
                byte[] data = VoiceFrame.encodeClientBound(out.secret(), out.packet());
                socket.send(new DatagramPacket(data, data.length, out.address()));
                sent.incrementAndGet();
            } catch (IOException | CodecException e) {
                Log.debug("udp send to %s failed: %s", out.address(), e);
            }
        }
    }

    @Override
    public void close() {
        socket.close();
    }
}
