package vcrelay.relay;

import java.security.SecureRandom;

final class ReplayFilter {
    static final int CAPACITY = 1 << 17;
    private static final int BITS = 18;
    private static final int TABLE = 1 << BITS;
    private static final long EMPTY = 0;

    private final long[] ring = new long[CAPACITY];
    private final long[] table = new long[TABLE];
    // secret per process: senders pick their IVs, so they must not be able to aim them at one slot
    private final long k0;
    private final long k1;
    private int next;

    ReplayFilter() {
        SecureRandom random = new SecureRandom();
        this.k0 = random.nextLong();
        this.k1 = random.nextLong();
    }

    synchronized boolean firstSeen(byte[] ivAndCiphertext) {
        if (ivAndCiphertext.length < 8) {
            return true;
        }
        long key = 0;
        for (int i = 0; i < 8; i++) {
            key = (key << 8) | (ivAndCiphertext[i] & 0xFF);
        }
        if (key == EMPTY) {
            key = 1;
        }
        if (contains(key)) {
            return false;
        }
        long evicted = ring[next];
        if (evicted != EMPTY) {
            remove(evicted);
        }
        ring[next] = key;
        next = (next + 1) % CAPACITY;
        insert(key);
        return true;
    }

    private int slot(long key) {
        long h = (key ^ k0) * 0x9E3779B97F4A7C15L;
        h ^= h >>> 29;
        h = (h ^ k1) * 0xBF58476D1CE4E5B9L;
        return (int) (h >>> (64 - BITS));
    }

    private boolean contains(long key) {
        for (int i = slot(key); ; i = (i + 1) & (TABLE - 1)) {
            if (table[i] == EMPTY) {
                return false;
            }
            if (table[i] == key) {
                return true;
            }
        }
    }

    private void insert(long key) {
        int i = slot(key);
        while (table[i] != EMPTY) {
            i = (i + 1) & (TABLE - 1);
        }
        table[i] = key;
    }

    private void remove(long key) {
        int hole = slot(key);
        while (table[hole] != key) {
            if (table[hole] == EMPTY) {
                return;
            }
            hole = (hole + 1) & (TABLE - 1);
        }
        // backward-shift deletion: an entry moves into the hole only if its home slot isn't between the two
        for (int j = (hole + 1) & (TABLE - 1); table[j] != EMPTY; j = (j + 1) & (TABLE - 1)) {
            int home = slot(table[j]);
            boolean stays = hole <= j ? hole < home && home <= j : hole < home || home <= j;
            if (!stays) {
                table[hole] = table[j];
                hole = j;
            }
        }
        table[hole] = EMPTY;
    }
}
