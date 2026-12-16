package vcrelay.codec;

public enum AudioCodec {
    VOIP,
    AUDIO,
    RESTRICTED_LOWDELAY;

    public static AudioCodec fromId(int id) {
        AudioCodec[] values = values();
        if (id < 0 || id >= values.length) {
            throw new CodecException("unknown codec id " + id);
        }
        return values[id];
    }
}
