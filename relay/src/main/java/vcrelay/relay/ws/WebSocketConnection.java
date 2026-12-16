package vcrelay.relay.ws;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

public final class WebSocketConnection {
    private static final int OP_CONTINUATION = 0x0;
    private static final int OP_TEXT = 0x1;
    private static final int OP_BINARY = 0x2;
    private static final int OP_CLOSE = 0x8;
    private static final int OP_PING = 0x9;
    private static final int OP_PONG = 0xA;

    private final Socket socket;
    private final OutputStream out;
    private final String remoteAddress;
    private final int maxMessageBytes;
    static final double PINGS_PER_SECOND = 2;
    static final double PING_BURST = 10;

    private final ScheduledExecutorService scheduler;
    private final Executor writers;
    private final ReentrantLock writeLock = new ReentrantLock();
    private final AtomicReference<byte[]> pendingPong = new AtomicReference<>();
    private final CountDownLatch closeFlushed = new CountDownLatch(1);

    private volatile boolean closeSent;
    private volatile boolean closed;
    private volatile long writeStartedNanos;
    volatile long lastReceivedNanos = System.nanoTime();
    private double pingTokens = PING_BURST; // reader thread only
    private long pingRefill = System.nanoTime();

    WebSocketConnection(Socket socket, OutputStream out, String remoteAddress, int maxMessageBytes,
                        ScheduledExecutorService scheduler, Executor writers) {
        this.socket = socket;
        this.out = out;
        this.remoteAddress = remoteAddress;
        this.maxMessageBytes = maxMessageBytes;
        this.scheduler = scheduler;
        this.writers = writers;
    }

    public String remoteAddress() {
        return remoteAddress;
    }

    public boolean isOpen() {
        return !closed && !closeSent;
    }

    public void sendBinary(byte[] data) throws IOException {
        if (closeSent) {
            throw new IOException("connection closing");
        }
        writeFrame(OP_BINARY, data);
    }

    void sendPing() throws IOException {
        if (!writeLock.tryLock()) {
            return;
        }
        try {
            writeFrameLocked(OP_PING, new byte[0]);
        } finally {
            writeLock.unlock();
        }
    }

    long writeStalledNanos(long now) {
        long started = writeStartedNanos;
        return started == 0 ? 0 : now - started;
    }

    public void close(int code, String reason) {
        if (closeSent || closed) {
            return;
        }
        closeSent = true;
        byte[] reasonBytes = reason == null ? new byte[0] : reason.getBytes(StandardCharsets.UTF_8);
        int reasonLength = Math.min(reasonBytes.length, 123);
        byte[] payload = new byte[2 + reasonLength];
        payload[0] = (byte) (code >>> 8);
        payload[1] = (byte) code;
        System.arraycopy(reasonBytes, 0, payload, 2, reasonLength);
        try {
            scheduler.schedule(this::closeSocket, 2, TimeUnit.SECONDS);
            writers.execute(() -> {
                try {
                    writeFrame(OP_CLOSE, payload);
                } catch (IOException ignored) {
                    closeSocket();
                } finally {
                    closeFlushed.countDown();
                }
            });
        } catch (RuntimeException e) {
            closeSocket();
        }
    }

    private void queuePong(byte[] payload) {
        if (pendingPong.getAndSet(payload) != null) {
            return;
        }
        try {
            writers.execute(() -> {
                byte[] next = pendingPong.getAndSet(null);
                if (next == null) {
                    return;
                }
                try {
                    writeFrame(OP_PONG, next);
                } catch (IOException e) {
                    closeSocket();
                }
            });
        } catch (RuntimeException e) {
            closeSocket();
        }
    }

    private boolean allowPing() {
        long now = System.nanoTime();
        pingTokens = Math.min(PING_BURST, pingTokens + (now - pingRefill) * PINGS_PER_SECOND / 1e9);
        pingRefill = now;
        if (pingTokens >= 1) {
            pingTokens -= 1;
            return true;
        }
        return false;
    }

    void finishClose() {
        if (closeSent) {
            try {
                closeFlushed.await(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        closeSocket();
    }

    void closeSocket() {
        closed = true;
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    private void writeFrame(int opcode, byte[] payload) throws IOException {
        writeLock.lock();
        try {
            writeFrameLocked(opcode, payload);
        } finally {
            writeLock.unlock();
        }
    }

    private void writeFrameLocked(int opcode, byte[] payload) throws IOException {
        if (closed) {
            throw new IOException("connection closed");
        }
        writeStartedNanos = System.nanoTime();
        try {
            int length = payload.length;
            out.write(0x80 | opcode);
            if (length < 126) {
                out.write(length);
            } else if (length <= 0xFFFF) {
                out.write(126);
                out.write(length >>> 8);
                out.write(length & 0xFF);
            } else {
                out.write(127);
                for (int shift = 56; shift >= 0; shift -= 8) {
                    out.write((int) (((long) length >>> shift) & 0xFF));
                }
            }
            out.write(payload);
            out.flush();
        } finally {
            writeStartedNanos = 0;
        }
    }

    void readLoop(InputStream in, WebSocketServer.Listener listener) {
        int closeCode = 1006;
        String closeReason = "";
        ByteArrayOutputStream fragments = null;
        try {
            loop:
            while (true) {
                int b0 = in.read();
                if (b0 < 0) {
                    break;
                }
                int b1 = readByte(in);
                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                long length = b1 & 0x7F;
                if ((b0 & 0x70) != 0) {
                    closeCode = fail(1002, "reserved bits set");
                    break;
                }
                if (!masked) {
                    closeCode = fail(1002, "client frames must be masked");
                    break;
                }
                if (length == 126) {
                    length = ((long) readByte(in) << 8) | readByte(in);
                } else if (length == 127) {
                    length = 0;
                    for (int i = 0; i < 8; i++) {
                        length = (length << 8) | readByte(in);
                    }
                    if (length < 0) {
                        closeCode = fail(1002, "bad length");
                        break;
                    }
                }
                boolean control = (opcode & 0x8) != 0;
                if (control && (length > 125 || !fin)) {
                    closeCode = fail(1002, "bad control frame");
                    break;
                }
                if (length > maxMessageBytes) {
                    closeCode = fail(1009, "message too big");
                    break;
                }
                byte[] mask = readFully(in, 4);
                byte[] payload = readFully(in, (int) length);
                for (int i = 0; i < payload.length; i++) {
                    payload[i] ^= mask[i & 3];
                }
                if (opcode == OP_BINARY || opcode == OP_CONTINUATION || opcode == OP_PONG) {
                    lastReceivedNanos = System.nanoTime();
                }

                switch (opcode) {
                    case OP_CONTINUATION -> {
                        if (fragments == null) {
                            closeCode = fail(1002, "unexpected continuation");
                            break loop;
                        }
                        if (fragments.size() + payload.length > maxMessageBytes) {
                            closeCode = fail(1009, "message too big");
                            break loop;
                        }
                        fragments.write(payload);
                        if (fin) {
                            byte[] message = fragments.toByteArray();
                            fragments = null;
                            if (!deliver(listener, message)) {
                                closeCode = 1011;
                                break loop;
                            }
                        }
                    }
                    case OP_TEXT -> {
                        closeCode = fail(1003, "binary messages only");
                        break loop;
                    }
                    case OP_BINARY -> {
                        if (fragments != null) {
                            closeCode = fail(1002, "interleaved message");
                            break loop;
                        }
                        if (fin) {
                            if (!deliver(listener, payload)) {
                                closeCode = 1011;
                                break loop;
                            }
                        } else {
                            fragments = new ByteArrayOutputStream();
                            fragments.write(payload);
                        }
                    }
                    case OP_CLOSE -> {
                        closeCode = payload.length >= 2 ? ((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF) : 1005;
                        if (payload.length > 2) {
                            closeReason = new String(payload, 2, payload.length - 2, StandardCharsets.UTF_8);
                        }
                        if (!closeSent) {
                            close(closeCode == 1005 ? 1000 : closeCode, "");
                        }
                        break loop;
                    }
                    case OP_PING -> {
                        if (!allowPing()) {
                            closeCode = fail(1008, "too many pings");
                            break loop;
                        }
                        queuePong(payload);
                    }
                    case OP_PONG -> {
                    }
                    default -> {
                        closeCode = fail(1002, "unknown opcode");
                        break loop;
                    }
                }
            }
        } catch (SocketTimeoutException e) {
            closeCode = 1001;
            closeReason = "read timeout";
        } catch (IOException e) {
            // peer vanished; keep 1006
        } finally {
            finishClose();
            try {
                listener.onClose(closeCode, closeReason);
            } catch (RuntimeException ignored) {
            }
        }
    }

    private boolean deliver(WebSocketServer.Listener listener, byte[] message) {
        try {
            listener.onMessage(message);
            return true;
        } catch (RuntimeException e) {
            WebSocketServer.LOG.warning("listener failed: " + e);
            close(1011, "internal error");
            return false;
        }
    }

    private int fail(int code, String reason) {
        close(code, reason);
        return code;
    }

    private static int readByte(InputStream in) throws IOException {
        int value = in.read();
        if (value < 0) {
            throw new IOException("unexpected end of stream");
        }
        return value;
    }

    private static byte[] readFully(InputStream in, int length) throws IOException {
        byte[] data = in.readNBytes(length);
        if (data.length != length) {
            throw new IOException("unexpected end of stream");
        }
        return data;
    }
}
