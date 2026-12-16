package vcrelay.codec;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class MojangHash {
    public static final String RELAY_AUTH_PREFIX = "vcrelay-auth:";

    private MojangHash() {
    }

    public static String relayServerId(String relayHost, String nonce) {
        return serverIdHash(RELAY_AUTH_PREFIX + ServerName.normalize(relayHost) + ":" + nonce);
    }

    public static String serverIdHash(String input) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest(input.getBytes(StandardCharsets.UTF_8));
            return new BigInteger(digest).toString(16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }
}
