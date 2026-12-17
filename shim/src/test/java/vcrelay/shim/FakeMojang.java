package vcrelay.shim;

import vcrelay.codec.Buf;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

// stands in for Mojang: a root key that signs each account's chat key, and the game's check against it
final class FakeMojang {
    static final FakeMojang REAL = new FakeMojang();

    private final KeyPair root = rsa();
    private final Map<UUID, KeyPair> accounts = new ConcurrentHashMap<>();

    ProfileKeys keys(UUID player) {
        return keys(player, this);
    }

    // an account whose chat key was signed by `signer`, checked against the real root
    ProfileKeys keys(UUID player, FakeMojang signer) {
        return new ProfileKeys() {
            @Override
            public Own own() throws GeneralSecurityException {
                KeyPair account = accounts.computeIfAbsent(player, ignored -> rsa());
                long expires = System.currentTimeMillis() + TimeUnit.HOURS.toMillis(48);
                byte[] publicKey = account.getPublic().getEncoded();
                return new Own(expires, publicKey, signer.sign(player, expires, publicKey), (who, voiceKey, until) -> {
                    Signature signature = Signature.getInstance("SHA256withRSA");
                    signature.initSign(account.getPrivate());
                    signature.update(ProfileKeys.identityStatement(who, voiceKey, until));
                    return signature.sign();
                });
            }

            @Override
            public boolean verify(UUID who, long expiresAtMillis, byte[] publicKey, byte[] mojangSignature) {
                return REAL.check(who, expiresAtMillis, publicKey, mojangSignature);
            }
        };
    }

    byte[] sign(UUID player, long expires, byte[] publicKey) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(root.getPrivate());
        signer.update(payload(player, expires, publicKey));
        return signer.sign();
    }

    boolean check(UUID player, long expires, byte[] publicKey, byte[] signature) {
        try {
            KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(publicKey));
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(root.getPublic());
            verifier.update(payload(player, expires, publicKey));
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static byte[] payload(UUID player, long expires, byte[] publicKey) {
        return new Buf().writeUuid(player).writeLong(expires).writeBytes(publicKey).toByteArray();
    }

    private static KeyPair rsa() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
