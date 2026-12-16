package vcrelay.codec;

import java.util.Objects;
import java.util.UUID;

public record PlayerState(boolean disabled, boolean disconnected, UUID uuid, String name, UUID group) {
    public PlayerState {
        Objects.requireNonNull(uuid, "uuid");
        Objects.requireNonNull(name, "name");
    }

    public void write(Buf buf) {
        buf.writeBoolean(disabled);
        buf.writeBoolean(disconnected);
        buf.writeUuid(uuid);
        buf.writeUtf(name);
        buf.writeBoolean(group != null);
        if (group != null) {
            buf.writeUuid(group);
        }
    }

    public static PlayerState read(Buf buf) {
        boolean disabled = buf.readBoolean();
        boolean disconnected = buf.readBoolean();
        UUID uuid = buf.readUuid();
        String name = buf.readUtf(SvcConstants.DEFAULT_MAX_STRING);
        UUID group = buf.readBoolean() ? buf.readUuid() : null;
        return new PlayerState(disabled, disconnected, uuid, name, group);
    }
}
