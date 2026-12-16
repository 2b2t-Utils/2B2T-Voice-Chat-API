package vcrelay.relay;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class AddressLimits {
    private static final int MAX_TRACKED = 100_000;

    private final double perSecond;
    private final double burst;
    private final Map<String, RateLimiter> buckets = new ConcurrentHashMap<>();

    AddressLimits(double perSecond, double burst) {
        this.perSecond = perSecond;
        this.burst = burst;
    }

    boolean tryAcquire(String address) {
        if (buckets.size() > MAX_TRACKED) {
            buckets.clear();
        }
        return buckets.computeIfAbsent(key(address), k -> new RateLimiter(perSecond, burst)).tryAcquire();
    }

    static String key(String address) {
        if (address == null || address.indexOf(':') < 0) {
            return address;
        }
        try {
            InetAddress parsed = InetAddress.getByName(address.startsWith("[") ? address.substring(1, address.length() - 1) : address);
            if (parsed instanceof Inet6Address) {
                byte[] raw = parsed.getAddress();
                return HexFormat.of().formatHex(raw, 0, 8) + "::/64";
            }
            return parsed.getHostAddress();
        } catch (UnknownHostException | IndexOutOfBoundsException e) {
            return address;
        }
    }
}
