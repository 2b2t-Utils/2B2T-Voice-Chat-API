package vcrelay.codec;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

public final class Secret {
    public static final int SIZE = 16;
    public static final int IV_SIZE = 12;
    public static final int TAG_BITS = 128;
    public static final int OVERHEAD = IV_SIZE + TAG_BITS / 8;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ThreadLocal<Cipher> CIPHER = ThreadLocal.withInitial(() -> {
        try {
            return Cipher.getInstance("AES/GCM/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES/GCM unavailable", e);
        }
    });

    private final byte[] bytes;
    private final SecretKeySpec key;

    private Secret(byte[] bytes) {
        this.bytes = bytes;
        this.key = new SecretKeySpec(bytes, "AES");
    }

    public static Secret random() {
        byte[] bytes = new byte[SIZE];
        RANDOM.nextBytes(bytes);
        return new Secret(bytes);
    }

    public static Secret of(byte[] bytes) {
        if (bytes.length != SIZE) {
            throw new IllegalArgumentException("secret must be " + SIZE + " bytes");
        }
        return new Secret(bytes.clone());
    }

    public static Secret read(Buf buf) {
        return new Secret(buf.readBytes(SIZE));
    }

    public void write(Buf buf) {
        buf.writeBytes(bytes);
    }

    public byte[] toBytes() {
        return bytes.clone();
    }

    public byte[] encrypt(byte[] plaintext) {
        byte[] iv = new byte[IV_SIZE];
        RANDOM.nextBytes(iv);
        try {
            Cipher cipher = CIPHER.get();
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] out = new byte[IV_SIZE + cipher.getOutputSize(plaintext.length)];
            System.arraycopy(iv, 0, out, 0, IV_SIZE);
            int written = cipher.doFinal(plaintext, 0, plaintext.length, out, IV_SIZE);
            return written == out.length - IV_SIZE ? out : Arrays.copyOf(out, IV_SIZE + written);
        } catch (GeneralSecurityException e) {
            throw new CodecException("encrypt failed", e);
        }
    }

    public byte[] decrypt(byte[] blob) {
        if (blob.length < OVERHEAD) {
            throw new CodecException("ciphertext too short");
        }
        try {
            Cipher cipher = CIPHER.get();
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, blob, 0, IV_SIZE));
            return cipher.doFinal(blob, IV_SIZE, blob.length - IV_SIZE);
        } catch (GeneralSecurityException e) {
            throw new CodecException("decrypt failed (wrong key or tampered packet)", e);
        }
    }

    public boolean matches(Secret other) {
        return other != null && MessageDigest.isEqual(bytes, other.bytes);
    }

    @Override
    public String toString() {
        return "Secret[redacted]";
    }
}
