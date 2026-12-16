package vcrelay.codec;

import java.util.Objects;
import java.util.UUID;

public record ClientGroup(UUID id, String name, boolean hasPassword, boolean persistent, boolean hidden, GroupType type) {
    public ClientGroup {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(type, "type");
    }

    public void write(Buf buf) {
        buf.writeUuid(id);
        buf.writeUtf(name, SvcConstants.CLIENT_GROUP_NAME_MAX);
        buf.writeBoolean(hasPassword);
        buf.writeBoolean(persistent);
        buf.writeBoolean(hidden);
        buf.writeShort(type.id);
    }

    public static ClientGroup read(Buf buf) {
        UUID id = buf.readUuid();
        String name = buf.readUtf(SvcConstants.CLIENT_GROUP_NAME_MAX);
        boolean hasPassword = buf.readBoolean();
        boolean persistent = buf.readBoolean();
        boolean hidden = buf.readBoolean();
        GroupType type = GroupType.fromId(buf.readShort());
        return new ClientGroup(id, name, hasPassword, persistent, hidden, type);
    }
}
