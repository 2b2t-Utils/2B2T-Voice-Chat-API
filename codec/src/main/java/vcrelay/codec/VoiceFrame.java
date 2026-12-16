package vcrelay.codec;

import java.util.UUID;

public final class VoiceFrame {
    private VoiceFrame() {
    }

    public record ServerBound(UUID player, byte[] ciphertext) {
    }

    public static byte[] encodeServerBound(UUID player, Secret secret, VoicePacket packet) {
        byte[] encrypted = seal(secret, packet);
        Buf buf = new Buf(1 + 16 + 3 + encrypted.length);
        buf.writeByte(SvcConstants.MAGIC);
        buf.writeUuid(player);
        buf.writeByteArray(encrypted);
        return buf.toByteArray();
    }

    public static ServerBound parseServerBound(byte[] datagram, int offset, int length) {
        Buf buf = Buf.wrap(datagram, offset, length);
        if (buf.readByte() != SvcConstants.MAGIC) {
            throw new CodecException("bad magic byte");
        }
        UUID player = buf.readUuid();
        byte[] ciphertext = buf.readByteArray(SvcConstants.MAX_PACKET_SIZE);
        return new ServerBound(player, ciphertext);
    }

    public static byte[] encodeClientBound(Secret secret, VoicePacket packet) {
        byte[] encrypted = seal(secret, packet);
        Buf buf = new Buf(1 + 3 + encrypted.length);
        buf.writeByte(SvcConstants.MAGIC);
        buf.writeByteArray(encrypted);
        return buf.toByteArray();
    }

    public static VoicePacket decodeClientBound(Secret secret, byte[] datagram, int offset, int length) {
        Buf buf = Buf.wrap(datagram, offset, length);
        if (buf.readByte() != SvcConstants.MAGIC) {
            throw new CodecException("bad magic byte");
        }
        return open(secret, buf.readByteArray(SvcConstants.MAX_PACKET_SIZE));
    }

    public static VoicePacket open(Secret secret, byte[] ciphertext) {
        return VoicePacket.decodePlain(secret.decrypt(ciphertext));
    }

    private static byte[] seal(Secret secret, VoicePacket packet) {
        byte[] encrypted = secret.encrypt(VoicePacket.encodePlain(packet));
        if (encrypted.length > SvcConstants.MAX_PACKET_SIZE) {
            throw new CodecException("encrypted packet exceeds " + SvcConstants.MAX_PACKET_SIZE + " bytes");
        }
        return encrypted;
    }
}
