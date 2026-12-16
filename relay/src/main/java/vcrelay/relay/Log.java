package vcrelay.relay;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.time.Instant;
import java.util.logging.ConsoleHandler;
import java.util.logging.Formatter;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

public final class Log {
    private static final Logger LOG = Logger.getLogger("vcrelay");

    private Log() {
    }

    public static void setup(boolean debug) {
        Logger root = Logger.getLogger("");
        for (Handler handler : root.getHandlers()) {
            root.removeHandler(handler);
        }
        ConsoleHandler console = new ConsoleHandler();
        console.setLevel(Level.ALL);
        console.setFormatter(new Formatter() {
            @Override
            public String format(LogRecord record) {
                StringBuilder line = new StringBuilder()
                        .append(Instant.ofEpochMilli(record.getMillis())).append(' ')
                        .append(record.getLevel().getName()).append(' ')
                        .append(record.getLoggerName()).append(": ")
                        .append(printable(formatMessage(record)).replace("\n", "\n  ")).append('\n');
                if (record.getThrown() != null) {
                    StringWriter trace = new StringWriter();
                    record.getThrown().printStackTrace(new PrintWriter(trace));
                    line.append(trace);
                }
                return line.toString();
            }
        });
        root.addHandler(console);
        root.setLevel(debug ? Level.FINE : Level.INFO);
    }

    private static final RateLimiter THROTTLE = new RateLimiter(1, 20);
    private static final java.util.concurrent.atomic.AtomicLong SUPPRESSED = new java.util.concurrent.atomic.AtomicLong();

    // for lines an attacker can trigger at will: at most ~1/s, the rest are counted
    public static void throttled(String format, Object... args) {
        if (!THROTTLE.tryAcquire()) {
            SUPPRESSED.incrementAndGet();
            return;
        }
        long skipped = SUPPRESSED.getAndSet(0);
        info(skipped == 0 ? format : format + " (%d similar lines skipped)", skipped == 0 ? args : append(args, skipped));
    }

    private static Object[] append(Object[] args, Object extra) {
        Object[] out = java.util.Arrays.copyOf(args, args.length + 1);
        out[args.length] = extra;
        return out;
    }

    static String printable(String message) {
        StringBuilder out = null;
        for (int i = 0; i < message.length(); i++) {
            char c = message.charAt(i);
            boolean bad = (c < 0x20 && c != '\n' && c != '\t') || c == 0x7f || (c >= 0x80 && c < 0xa0)
                    || Character.getType(c) == Character.FORMAT;
            if (bad && out == null) {
                out = new StringBuilder(message.length()).append(message, 0, i);
            }
            if (out != null) {
                out.append(bad ? '?' : c);
            }
        }
        return out == null ? message : out.toString();
    }

    public static void info(String format, Object... args) {
        if (LOG.isLoggable(Level.INFO)) {
            LOG.info(String.format(format, args));
        }
    }

    public static void warn(String format, Object... args) {
        if (LOG.isLoggable(Level.WARNING)) {
            LOG.warning(String.format(format, args));
        }
    }

    public static void debug(String format, Object... args) {
        if (LOG.isLoggable(Level.FINE)) {
            LOG.fine(String.format(format, args));
        }
    }

    public static void error(String message, Throwable error) {
        LOG.log(Level.SEVERE, message, error);
    }
}
