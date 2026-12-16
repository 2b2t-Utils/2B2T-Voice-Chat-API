package vcrelay.relay;

import java.util.UUID;

public interface Authenticator {
    record Profile(UUID uuid, String name) {
    }

    final class AuthException extends Exception {
        private static final long serialVersionUID = 1L;

        public AuthException(String message) {
            super(message);
        }

        public AuthException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    Profile verify(String username, String serverId) throws AuthException;
}
