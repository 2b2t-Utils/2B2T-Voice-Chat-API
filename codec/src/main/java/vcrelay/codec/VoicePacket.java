package vcrelay.codec;

import java.util.Objects;
import java.util.UUID;

public sealed interface VoicePacket {
    int WHISPER_FLAG = 0x01;
    int CATEGORY_FLAG = 0x02;

    int id();

    void writeBody(Buf buf);

    static byte[] encodePlain(VoicePacket packet) {
        Buf buf = new Buf();
        buf.writeByte(packet.id());
        packet.writeBody(buf);
        return buf.toByteArray();
    }

    static VoicePacket decodePlain(byte[] plaintext) {
        Buf buf = Buf.wrap(plaintext);
        int id = buf.readUnsignedByte();
        return switch (id) {
            case Mic.ID -> Mic.read(buf);
            case PlayerSound.ID -> PlayerSound.read(buf);
            case GroupSound.ID -> GroupSound.read(buf);
            case LocationSound.ID -> LocationSound.read(buf);
            case Authenticate.ID -> Authenticate.read(buf);
            case AuthenticateAck.ID -> new AuthenticateAck();
            case Ping.ID -> Ping.read(buf);
            case KeepAlive.ID -> new KeepAlive();
            case ConnectionCheck.ID -> new ConnectionCheck();
            case ConnectionCheckAck.ID -> new ConnectionCheckAck();
            default -> throw new CodecException("unknown voice packet id " + id);
        };
    }

    private static byte soundFlags(boolean whispering, String category) {
        int flags = 0;
        if (whispering) {
            flags |= WHISPER_FLAG;
        }
        if (category != null) {
            flags |= CATEGORY_FLAG;
        }
        return (byte) flags;
    }

    private static void writeCategory(Buf buf, String category) {
        if (category != null) {
            buf.writeUtf(category, SvcConstants.CATEGORY_MAX);
        }
    }

    private static String readCategory(Buf buf, byte flags) {
        return (flags & CATEGORY_FLAG) != 0 ? buf.readUtf(SvcConstants.CATEGORY_MAX) : null;
    }

    record Mic(byte[] opus, long sequence, boolean whispering) implements VoicePacket {
        public static final int ID = 1;

        public Mic {
            Objects.requireNonNull(opus, "opus");
        }

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeByteArray(opus).writeLong(sequence).writeBoolean(whispering);
        }

        static Mic read(Buf buf) {
            byte[] opus = buf.readByteArray(SvcConstants.MAX_PACKET_SIZE);
            long sequence = buf.readLong();
            boolean whispering = buf.readBoolean();
            return new Mic(opus, sequence, whispering);
        }
    }

    record PlayerSound(UUID channelId, UUID sender, byte[] opus, long sequence, float distance, boolean whispering,
                       String category) implements VoicePacket {
        public static final int ID = 2;

        public PlayerSound {
            Objects.requireNonNull(channelId, "channelId");
            Objects.requireNonNull(sender, "sender");
            Objects.requireNonNull(opus, "opus");
        }

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(channelId).writeUuid(sender).writeByteArray(opus).writeLong(sequence).writeFloat(distance);
            buf.writeByte(soundFlags(whispering, category));
            writeCategory(buf, category);
        }

        static PlayerSound read(Buf buf) {
            UUID channelId = buf.readUuid();
            UUID sender = buf.readUuid();
            byte[] opus = buf.readByteArray(SvcConstants.MAX_PACKET_SIZE);
            long sequence = buf.readLong();
            float distance = buf.readFloat();
            byte flags = buf.readByte();
            return new PlayerSound(channelId, sender, opus, sequence, distance, (flags & WHISPER_FLAG) != 0, readCategory(buf, flags));
        }
    }

    record GroupSound(UUID channelId, UUID sender, byte[] opus, long sequence, String category) implements VoicePacket {
        public static final int ID = 3;

        public GroupSound {
            Objects.requireNonNull(channelId, "channelId");
            Objects.requireNonNull(sender, "sender");
            Objects.requireNonNull(opus, "opus");
        }

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(channelId).writeUuid(sender).writeByteArray(opus).writeLong(sequence);
            buf.writeByte(soundFlags(false, category));
            writeCategory(buf, category);
        }

        static GroupSound read(Buf buf) {
            UUID channelId = buf.readUuid();
            UUID sender = buf.readUuid();
            byte[] opus = buf.readByteArray(SvcConstants.MAX_PACKET_SIZE);
            long sequence = buf.readLong();
            byte flags = buf.readByte();
            return new GroupSound(channelId, sender, opus, sequence, readCategory(buf, flags));
        }
    }

    record LocationSound(UUID channelId, UUID sender, double x, double y, double z, byte[] opus, long sequence,
                         float distance, String category) implements VoicePacket {
        public static final int ID = 4;

        public LocationSound {
            Objects.requireNonNull(channelId, "channelId");
            Objects.requireNonNull(sender, "sender");
            Objects.requireNonNull(opus, "opus");
        }

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(channelId).writeUuid(sender).writeDouble(x).writeDouble(y).writeDouble(z);
            buf.writeByteArray(opus).writeLong(sequence).writeFloat(distance);
            buf.writeByte(soundFlags(false, category));
            writeCategory(buf, category);
        }

        static LocationSound read(Buf buf) {
            UUID channelId = buf.readUuid();
            UUID sender = buf.readUuid();
            double x = buf.readDouble();
            double y = buf.readDouble();
            double z = buf.readDouble();
            byte[] opus = buf.readByteArray(SvcConstants.MAX_PACKET_SIZE);
            long sequence = buf.readLong();
            float distance = buf.readFloat();
            byte flags = buf.readByte();
            return new LocationSound(channelId, sender, x, y, z, opus, sequence, distance, readCategory(buf, flags));
        }
    }

    record Authenticate(UUID player, Secret secret) implements VoicePacket {
        public static final int ID = 5;

        public Authenticate {
            Objects.requireNonNull(player, "player");
            Objects.requireNonNull(secret, "secret");
        }

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(player);
            secret.write(buf);
        }

        static Authenticate read(Buf buf) {
            UUID player = buf.readUuid();
            Secret secret = Secret.read(buf);
            return new Authenticate(player, secret);
        }
    }

    record AuthenticateAck() implements VoicePacket {
        public static final int ID = 6;

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
        }
    }

    record Ping(UUID pingId, long timestamp) implements VoicePacket {
        public static final int ID = 7;

        public Ping {
            Objects.requireNonNull(pingId, "pingId");
        }

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(pingId).writeLong(timestamp);
        }

        static Ping read(Buf buf) {
            UUID pingId = buf.readUuid();
            long timestamp = buf.readLong();
            return new Ping(pingId, timestamp);
        }
    }

    record KeepAlive() implements VoicePacket {
        public static final int ID = 8;

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
        }
    }

    record ConnectionCheck() implements VoicePacket {
        public static final int ID = 9;

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
        }
    }

    record ConnectionCheckAck() implements VoicePacket {
        public static final int ID = 10;

        @Override
        public int id() {
            return ID;
        }

        @Override
        public void writeBody(Buf buf) {
        }
    }
}
