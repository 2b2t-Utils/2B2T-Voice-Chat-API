package vcrelay.relay;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

final class OfflineAuthenticator implements Authenticator {
    @Override
    public Profile verify(String username, String serverId) {
        return new Profile(offlineUuid(username), username);
    }

    static UUID offlineUuid(String username) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(StandardCharsets.UTF_8));
    }
}
