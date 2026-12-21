package vcrelay.shim;

import vcrelay.codec.Buf;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

// The account's Mojang chat key, the one Minecraft signs chat with, as the game holds it. The voice code never gets its
// private half: the game hands over the public half, Mojang's certificate for it and a signer that signs one statement
// with the private half, inside the game. The public half and the certificate are what other players check.
public interface ProfileKeys {
    record Own(long expiresAtMillis, byte[] publicKey, byte[] mojangSignature, IdentitySigner signer) {
    }

    // the game signs identityStatement(player, voiceKey, expiresAtMillis) with the private half of this chat key
    // (SHA256withRSA), and nothing else
    interface IdentitySigner {
        byte[] signIdentity(UUID player, byte[] voiceKey, long expiresAtMillis) throws Exception;
    }

    // null when the account has no chat key, or the game couldn't get one from Mojang yet
    Own own() throws Exception;

    // true only if Mojang signed this public key (X.509) for this player, valid until expiresAtMillis
    boolean verify(UUID player, long expiresAtMillis, byte[] publicKey, byte[] mojangSignature);

    // when the game has no chat key: a likely reason the client knows about (a mod that blocks chat keys, say), for
    // the player to read, or null
    default String missingKeyHint() {
        return null;
    }

    // the only bytes ever signed with the chat key: this player's end-to-end voice key and how long it's good for. They
    // start with a label, so they can never pass for a signed chat message (those start with the int 1).
    static byte[] identityStatement(UUID player, byte[] voiceKey, long expiresAtMillis) {
        return new Buf().writeBytes("vcrelay-e2e-v1 identity".getBytes(StandardCharsets.US_ASCII)).writeByte(0)
                .writeUuid(player).writeBytes(voiceKey).writeLong(expiresAtMillis).toByteArray();
    }
}
