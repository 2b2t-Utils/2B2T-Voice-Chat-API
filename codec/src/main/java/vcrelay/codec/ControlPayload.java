package vcrelay.codec;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

public sealed interface ControlPayload {
    int RELAY_PROTOCOL_VERSION = 3;
    int CHANNEL_MAX = 64;
    int VISIBLE_MAX_ENTRIES = 512;
    int STATES_MAX_ENTRIES = 65_536;
    int E2E_MAX_ENTRIES = 32;
    int E2E_MAX_BLOB = 2048;

    String channel();

    void writeBody(Buf buf);

    static byte[] encodeFrame(ControlPayload payload) {
        Buf buf = new Buf();
        buf.writeUtf(payload.channel(), CHANNEL_MAX);
        payload.writeBody(buf);
        return buf.toByteArray();
    }

    static ControlPayload decodeFrame(byte[] frame) {
        Buf buf = Buf.wrap(frame);
        String channel = buf.readUtf(CHANNEL_MAX);
        return decodeBody(channel, buf);
    }

    static byte[] encodeBody(ControlPayload payload) {
        Buf buf = new Buf();
        payload.writeBody(buf);
        return buf.toByteArray();
    }

    static ControlPayload decodeBody(String channel, Buf buf) {
        return switch (channel) {
            case RequestSecret.CHANNEL -> new RequestSecret(buf.readInt());
            case UpdateState.CHANNEL -> new UpdateState(buf.readBoolean());
            case CreateGroup.CHANNEL -> CreateGroup.read(buf);
            case JoinGroup.CHANNEL -> JoinGroup.read(buf);
            case LeaveGroup.CHANNEL -> new LeaveGroup();
            case SecretInfo.CHANNEL -> SecretInfo.read(buf);
            case State.CHANNEL -> new State(PlayerState.read(buf));
            case States.CHANNEL -> States.read(buf);
            case RemoveState.CHANNEL -> new RemoveState(buf.readUuid());
            case AddGroup.CHANNEL -> new AddGroup(ClientGroup.read(buf));
            case RemoveGroup.CHANNEL -> new RemoveGroup(buf.readUuid());
            case JoinedGroup.CHANNEL -> JoinedGroup.read(buf);
            case Hello.CHANNEL -> Hello.read(buf);
            case Challenge.CHANNEL -> new Challenge(buf.readUtf(64), buf.readUtf(255));
            case Verify.CHANNEL -> new Verify(buf.readUtf(16));
            case AuthOk.CHANNEL -> AuthOk.read(buf);
            case Visible.CHANNEL -> Visible.read(buf);
            case E2e.CHANNEL -> E2e.read(buf);
            case RelayError.CHANNEL -> new RelayError(buf.readUtf(64), buf.readUtf(512));
            default -> throw new CodecException("unknown channel " + channel);
        };
    }

    private static void writeOptionalUtf(Buf buf, String value, int max) {
        buf.writeBoolean(value != null);
        if (value != null) {
            buf.writeUtf(value, max);
        }
    }

    private static String readOptionalUtf(Buf buf, int max) {
        return buf.readBoolean() ? buf.readUtf(max) : null;
    }

    record RequestSecret(int compatibilityVersion) implements ControlPayload {
        public static final String CHANNEL = "voicechat:request_secret";

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeInt(compatibilityVersion);
        }
    }

    record UpdateState(boolean disabled) implements ControlPayload {
        public static final String CHANNEL = "voicechat:update_state";

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeBoolean(disabled);
        }
    }

    record CreateGroup(String name, String password, GroupType type) implements ControlPayload {
        public static final String CHANNEL = "voicechat:create_group";

        public CreateGroup {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(type, "type");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUtf(name, SvcConstants.GROUP_NAME_MAX);
            writeOptionalUtf(buf, password, SvcConstants.CREATE_PASSWORD_MAX);
            buf.writeShort(type.id);
        }

        static CreateGroup read(Buf buf) {
            String name = buf.readUtf(SvcConstants.GROUP_NAME_MAX);
            String password = readOptionalUtf(buf, SvcConstants.CREATE_PASSWORD_MAX);
            GroupType type = GroupType.fromId(buf.readShort());
            return new CreateGroup(name, password, type);
        }
    }

    record JoinGroup(UUID group, String password) implements ControlPayload {
        public static final String CHANNEL = "voicechat:set_group";

        public JoinGroup {
            Objects.requireNonNull(group, "group");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(group);
            writeOptionalUtf(buf, password, SvcConstants.JOIN_PASSWORD_MAX);
        }

        static JoinGroup read(Buf buf) {
            UUID group = buf.readUuid();
            String password = readOptionalUtf(buf, SvcConstants.JOIN_PASSWORD_MAX);
            return new JoinGroup(group, password);
        }
    }

    record LeaveGroup() implements ControlPayload {
        public static final String CHANNEL = "voicechat:leave_group";

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
        }
    }

    record SecretInfo(Secret secret, int serverPort, UUID player, AudioCodec codec, int mtuSize, double voiceDistance,
                      int keepAlive, boolean groupsEnabled, String voiceHost, boolean allowRecording)
            implements ControlPayload {
        public static final String CHANNEL = "voicechat:secret";

        public SecretInfo {
            Objects.requireNonNull(secret, "secret");
            Objects.requireNonNull(player, "player");
            Objects.requireNonNull(codec, "codec");
            Objects.requireNonNull(voiceHost, "voiceHost");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            secret.write(buf);
            buf.writeInt(serverPort);
            buf.writeUuid(player);
            buf.writeByte(codec.ordinal());
            buf.writeInt(mtuSize);
            buf.writeDouble(voiceDistance);
            buf.writeInt(keepAlive);
            buf.writeBoolean(groupsEnabled);
            buf.writeUtf(voiceHost);
            buf.writeBoolean(allowRecording);
        }

        static SecretInfo read(Buf buf) {
            Secret secret = Secret.read(buf);
            int serverPort = buf.readInt();
            UUID player = buf.readUuid();
            AudioCodec codec = AudioCodec.fromId(buf.readUnsignedByte());
            int mtu = buf.readInt();
            double distance = buf.readDouble();
            int keepAlive = buf.readInt();
            boolean groups = buf.readBoolean();
            String voiceHost = buf.readUtf();
            boolean allowRecording = buf.readBoolean();
            return new SecretInfo(secret, serverPort, player, codec, mtu, distance, keepAlive, groups, voiceHost, allowRecording);
        }
    }

    record State(PlayerState state) implements ControlPayload {
        public static final String CHANNEL = "voicechat:state";

        public State {
            Objects.requireNonNull(state, "state");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            state.write(buf);
        }
    }

    record States(List<PlayerState> states) implements ControlPayload {
        public static final String CHANNEL = "voicechat:states";

        public States {
            states = List.copyOf(states);
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeInt(states.size());
            for (PlayerState state : states) {
                state.write(buf);
            }
        }

        static States read(Buf buf) {
            int count = buf.readInt();
            if (count < 0 || count > STATES_MAX_ENTRIES) {
                throw new CodecException("bad state count " + count);
            }
            List<PlayerState> states = new ArrayList<>(Math.min(count, 1024));
            for (int i = 0; i < count; i++) {
                states.add(PlayerState.read(buf));
            }
            return new States(states);
        }
    }

    record RemoveState(UUID player) implements ControlPayload {
        public static final String CHANNEL = "voicechat:remove_state";

        public RemoveState {
            Objects.requireNonNull(player, "player");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(player);
        }
    }

    record AddGroup(ClientGroup group) implements ControlPayload {
        public static final String CHANNEL = "voicechat:add_group";

        public AddGroup {
            Objects.requireNonNull(group, "group");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            group.write(buf);
        }
    }

    record RemoveGroup(UUID group) implements ControlPayload {
        public static final String CHANNEL = "voicechat:remove_group";

        public RemoveGroup {
            Objects.requireNonNull(group, "group");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(group);
        }
    }

    record JoinedGroup(UUID group, boolean wrongPassword) implements ControlPayload {
        public static final String CHANNEL = "voicechat:joined_group";

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeBoolean(group != null);
            if (group != null) {
                buf.writeUuid(group);
            }
            buf.writeBoolean(wrongPassword);
        }

        static JoinedGroup read(Buf buf) {
            UUID group = buf.readBoolean() ? buf.readUuid() : null;
            boolean wrongPassword = buf.readBoolean();
            return new JoinedGroup(group, wrongPassword);
        }
    }

    record Hello(int protocolVersion, String clientVersion, String mcServer, String resumeToken) implements ControlPayload {
        public static final String CHANNEL = "vcrelay:hello";

        public Hello {
            Objects.requireNonNull(clientVersion, "clientVersion");
            Objects.requireNonNull(mcServer, "mcServer");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeInt(protocolVersion);
            buf.writeUtf(clientVersion, 64);
            buf.writeUtf(mcServer, 255);
            writeOptionalUtf(buf, resumeToken, 128);
        }

        static Hello read(Buf buf) {
            int version = buf.readInt();
            String clientVersion = buf.readUtf(64);
            String mcServer = buf.readUtf(255);
            String token = readOptionalUtf(buf, 128);
            return new Hello(version, clientVersion, mcServer, token);
        }
    }

    record Challenge(String nonce, String relayHost) implements ControlPayload {
        public static final String CHANNEL = "vcrelay:challenge";

        public Challenge {
            Objects.requireNonNull(nonce, "nonce");
            Objects.requireNonNull(relayHost, "relayHost");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUtf(nonce, 64);
            buf.writeUtf(relayHost, 255);
        }
    }

    record Verify(String username) implements ControlPayload {
        public static final String CHANNEL = "vcrelay:verify";

        public Verify {
            Objects.requireNonNull(username, "username");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUtf(username, 16);
        }
    }

    record AuthOk(UUID player, String name, String resumeToken, long expiresAtMillis) implements ControlPayload {
        public static final String CHANNEL = "vcrelay:auth_ok";

        public AuthOk {
            Objects.requireNonNull(player, "player");
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(resumeToken, "resumeToken");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUuid(player);
            buf.writeUtf(name, 16);
            buf.writeUtf(resumeToken, 128);
            buf.writeLong(expiresAtMillis);
        }

        static AuthOk read(Buf buf) {
            UUID player = buf.readUuid();
            String name = buf.readUtf(16);
            String token = buf.readUtf(128);
            long expires = buf.readLong();
            return new AuthOk(player, name, token, expires);
        }
    }

    record Seen(UUID player, float distance) {
        public Seen {
            Objects.requireNonNull(player, "player");
        }
    }

    record Visible(List<Seen> players) implements ControlPayload {
        public static final String CHANNEL = "vcrelay:visible";

        public Visible {
            players = List.copyOf(players);
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeVarInt(players.size());
            for (Seen seen : players) {
                buf.writeUuid(seen.player());
                buf.writeFloat(seen.distance());
            }
        }

        static Visible read(Buf buf) {
            int count = buf.readVarInt();
            if (count < 0 || count > VISIBLE_MAX_ENTRIES) {
                throw new CodecException("bad visible count " + count);
            }
            List<Seen> players = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                UUID player = buf.readUuid();
                float distance = buf.readFloat();
                players.add(new Seen(player, distance));
            }
            return new Visible(players);
        }
    }

    record E2eEntry(UUID peer, byte[] blob) {
        public E2eEntry {
            Objects.requireNonNull(peer, "peer");
            Objects.requireNonNull(blob, "blob");
            if (blob.length > E2E_MAX_BLOB) {
                throw new CodecException("e2e message too large (" + blob.length + " > " + E2E_MAX_BLOB + ")");
            }
        }
    }

    // end-to-end key traffic, opaque to the relay. client -> relay: peer is the recipient. relay -> client: the sender.
    record E2e(List<E2eEntry> entries) implements ControlPayload {
        public static final String CHANNEL = "vcrelay:e2e";

        public E2e {
            entries = List.copyOf(entries);
            if (entries.isEmpty() || entries.size() > E2E_MAX_ENTRIES) {
                throw new CodecException("bad e2e entry count " + entries.size());
            }
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeVarInt(entries.size());
            for (E2eEntry entry : entries) {
                buf.writeUuid(entry.peer());
                buf.writeByteArray(entry.blob());
            }
        }

        static E2e read(Buf buf) {
            int count = buf.readVarInt();
            if (count < 1 || count > E2E_MAX_ENTRIES) {
                throw new CodecException("bad e2e entry count " + count);
            }
            List<E2eEntry> entries = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                UUID peer = buf.readUuid();
                entries.add(new E2eEntry(peer, buf.readByteArray(E2E_MAX_BLOB)));
            }
            return new E2e(entries);
        }
    }

    record RelayError(String code, String message) implements ControlPayload {
        public static final String CHANNEL = "vcrelay:error";

        public RelayError {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(message, "message");
        }

        @Override
        public String channel() {
            return CHANNEL;
        }

        @Override
        public void writeBody(Buf buf) {
            buf.writeUtf(code, 64);
            buf.writeUtf(message.length() > 512 ? message.substring(0, 512) : message, 512);
        }
    }
}
