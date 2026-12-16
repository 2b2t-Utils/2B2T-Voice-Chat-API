package vcrelay.codec;

public final class SvcConstants {
    private SvcConstants() {
    }

    public static final int COMPATIBILITY_VERSION = 20;

    public static final int DEFAULT_PORT = 24454;
    public static final int SAMPLE_RATE = 48_000;
    public static final int FRAME_SIZE = 960;
    public static final int MAX_OPUS_PAYLOAD = 1275;
    public static final int MAX_PACKET_SIZE = 2048;
    public static final byte MAGIC = (byte) 0xFF;

    public static final int DEFAULT_MAX_STRING = 32767;
    public static final int GROUP_NAME_MAX = 24;
    public static final int CREATE_PASSWORD_MAX = 24;
    public static final int JOIN_PASSWORD_MAX = 512;
    public static final int CLIENT_GROUP_NAME_MAX = 512;
    public static final int CATEGORY_MAX = 16;

    public static final String GROUP_REGEX = "^[^\\p{C}\\s][^\\p{C}]{0,23}$";

    public static final double DEFAULT_VOICE_DISTANCE = 48.0;
    public static final double DEFAULT_WHISPER_DISTANCE = 24.0;
    public static final int DEFAULT_KEEP_ALIVE_MS = 1000;
}
