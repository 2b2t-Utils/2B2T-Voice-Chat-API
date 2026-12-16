package vcrelay.shim;

public final class SafeText {
    public static final int MAX_CHARS = 160;

    private SafeText() {
    }

    public static String forChat(String raw) {
        return clean(raw, MAX_CHARS);
    }

    public static String clean(String raw, int max) {
        if (raw == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(raw.length(), max));
        boolean lastWasSpace = false;
        for (int i = 0; i < raw.length(); ) {
            int cp = raw.codePointAt(i);
            i += Character.charCount(cp);
            if (cp == '§') {
                if (i < raw.length()) {
                    i += Character.charCount(raw.codePointAt(i)); // drop the code character too
                }
                continue;
            }
            if (Character.isWhitespace(cp) || Character.isSpaceChar(cp)) {
                if (!lastWasSpace && out.length() > 0 && out.length() < max) {
                    out.append(' ');
                    lastWasSpace = true;
                }
                continue;
            }
            if (hidden(cp)) {
                continue;
            }
            if (out.length() + Character.charCount(cp) > max) {
                break; // never split a surrogate pair
            }
            out.appendCodePoint(cp);
            lastWasSpace = false;
        }
        return out.toString().strip();
    }

    // control, bidi, zero-width and other invisible characters, lone surrogates, and blank-looking Hangul fillers
    private static boolean hidden(int cp) {
        int type = Character.getType(cp);
        return Character.isISOControl(cp) || type == Character.FORMAT || type == Character.SURROGATE
                || cp == 0x115F || cp == 0x1160 || cp == 0x3164 || cp == 0xFFA0;
    }
}
