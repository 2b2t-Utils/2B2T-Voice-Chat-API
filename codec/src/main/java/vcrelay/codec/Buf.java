package vcrelay.codec;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;

public final class Buf {
    private byte[] data;
    private int readIndex;
    private int writeIndex;

    public Buf() {
        this(64);
    }

    public Buf(int initialCapacity) {
        this.data = new byte[Math.max(16, initialCapacity)];
    }

    private Buf(byte[] data, int offset, int length) {
        this.data = data;
        this.readIndex = offset;
        this.writeIndex = offset + length;
    }

    public static Buf wrap(byte[] bytes) {
        return new Buf(bytes, 0, bytes.length);
    }

    public static Buf wrap(byte[] bytes, int offset, int length) {
        if (offset < 0 || length < 0 || offset > bytes.length - length) {
            throw new IllegalArgumentException("range out of bounds");
        }
        return new Buf(bytes, offset, length);
    }

    public int readableBytes() {
        return writeIndex - readIndex;
    }

    public boolean isReadable() {
        return readIndex < writeIndex;
    }

    public byte[] toByteArray() {
        return Arrays.copyOfRange(data, readIndex, writeIndex);
    }

    private void ensureWritable(int extra) {
        int needed = writeIndex + extra;
        if (needed < 0) {
            throw new CodecException("buffer too large");
        }
        if (needed > data.length) {
            data = Arrays.copyOf(data, Math.max(needed, data.length * 2));
        }
    }

    public Buf writeByte(int value) {
        ensureWritable(1);
        data[writeIndex++] = (byte) value;
        return this;
    }

    public Buf writeBoolean(boolean value) {
        return writeByte(value ? 1 : 0);
    }

    public Buf writeShort(int value) {
        ensureWritable(2);
        data[writeIndex++] = (byte) (value >>> 8);
        data[writeIndex++] = (byte) value;
        return this;
    }

    public Buf writeInt(int value) {
        ensureWritable(4);
        for (int shift = 24; shift >= 0; shift -= 8) {
            data[writeIndex++] = (byte) (value >>> shift);
        }
        return this;
    }

    public Buf writeLong(long value) {
        ensureWritable(8);
        for (int shift = 56; shift >= 0; shift -= 8) {
            data[writeIndex++] = (byte) (value >>> shift);
        }
        return this;
    }

    public Buf writeFloat(float value) {
        return writeInt(Float.floatToIntBits(value));
    }

    public Buf writeDouble(double value) {
        return writeLong(Double.doubleToLongBits(value));
    }

    public Buf writeBytes(byte[] bytes) {
        return writeBytes(bytes, 0, bytes.length);
    }

    public Buf writeBytes(byte[] bytes, int offset, int length) {
        ensureWritable(length);
        System.arraycopy(bytes, offset, data, writeIndex, length);
        writeIndex += length;
        return this;
    }

    public Buf writeVarInt(int value) {
        while ((value & ~0x7F) != 0) {
            writeByte((value & 0x7F) | 0x80);
            value >>>= 7;
        }
        return writeByte(value);
    }

    public Buf writeUuid(UUID uuid) {
        return writeLong(uuid.getMostSignificantBits()).writeLong(uuid.getLeastSignificantBits());
    }

    public Buf writeByteArray(byte[] bytes) {
        writeVarInt(bytes.length);
        return writeBytes(bytes);
    }

    public Buf writeUtf(String value, int maxChars) {
        if (value.length() > maxChars) {
            throw new CodecException("string too long (" + value.length() + " > " + maxChars + ")");
        }
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > maxChars * 3) {
            throw new CodecException("encoded string too long (" + bytes.length + " bytes)");
        }
        writeVarInt(bytes.length);
        return writeBytes(bytes);
    }

    public Buf writeUtf(String value) {
        return writeUtf(value, SvcConstants.DEFAULT_MAX_STRING);
    }

    private void require(int count) {
        if (count < 0 || readableBytes() < count) {
            throw new CodecException("buffer underflow (need " + count + ", have " + readableBytes() + ")");
        }
    }

    public byte readByte() {
        require(1);
        return data[readIndex++];
    }

    public int readUnsignedByte() {
        return readByte() & 0xFF;
    }

    public boolean readBoolean() {
        return readByte() != 0;
    }

    public short readShort() {
        require(2);
        int value = ((data[readIndex] & 0xFF) << 8) | (data[readIndex + 1] & 0xFF);
        readIndex += 2;
        return (short) value;
    }

    public int readInt() {
        require(4);
        int value = 0;
        for (int i = 0; i < 4; i++) {
            value = (value << 8) | (data[readIndex++] & 0xFF);
        }
        return value;
    }

    public long readLong() {
        require(8);
        long value = 0;
        for (int i = 0; i < 8; i++) {
            value = (value << 8) | (data[readIndex++] & 0xFFL);
        }
        return value;
    }

    public float readFloat() {
        return Float.intBitsToFloat(readInt());
    }

    public double readDouble() {
        return Double.longBitsToDouble(readLong());
    }

    public byte[] readBytes(int count) {
        require(count);
        byte[] out = Arrays.copyOfRange(data, readIndex, readIndex + count);
        readIndex += count;
        return out;
    }

    public byte[] readRemaining() {
        return readBytes(readableBytes());
    }

    public int readVarInt() {
        int value = 0;
        int position = 0;
        byte current;
        do {
            if (position >= 5) {
                throw new CodecException("VarInt too big");
            }
            current = readByte();
            value |= (current & 0x7F) << (7 * position);
            position++;
        } while ((current & 0x80) != 0);
        return value;
    }

    public UUID readUuid() {
        long most = readLong();
        long least = readLong();
        return new UUID(most, least);
    }

    public byte[] readByteArray(int maxLength) {
        int length = readVarInt();
        if (length < 0 || length > maxLength) {
            throw new CodecException("byte array too large (" + length + " > " + maxLength + ")");
        }
        return readBytes(length);
    }

    public String readUtf(int maxChars) {
        int length = readVarInt();
        if (length < 0 || length > maxChars * 4) {
            throw new CodecException("encoded string too long (" + length + " bytes)");
        }
        require(length);
        String value = new String(data, readIndex, length, StandardCharsets.UTF_8);
        readIndex += length;
        if (value.length() > maxChars) {
            throw new CodecException("string too long (" + value.length() + " > " + maxChars + ")");
        }
        return value;
    }

    public String readUtf() {
        return readUtf(SvcConstants.DEFAULT_MAX_STRING);
    }
}
