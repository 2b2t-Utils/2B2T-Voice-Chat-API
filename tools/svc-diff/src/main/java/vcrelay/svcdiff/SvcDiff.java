package vcrelay.svcdiff;

import vcrelay.codec.Buf;
import vcrelay.codec.ClientGroup;
import vcrelay.codec.GroupType;
import vcrelay.codec.PlayerState;
import vcrelay.codec.Secret;
import vcrelay.codec.VoiceFrame;
import vcrelay.codec.VoicePacket;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

public final class SvcDiff {
    private static final String COMMON = "de.maxhenkel.voicechat.voice.common.";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static ClassLoader svc;
    private static int passed;
    private static int failed;
    private static int skipped;

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: SvcDiff <voicechat-bukkit.jar> <netty jar>...");
            System.exit(2);
        }
        URL[] urls = new URL[args.length];
        for (int i = 0; i < args.length; i++) {
            urls[i] = Path.of(args[i]).toUri().toURL();
        }
        svc = new URLClassLoader(urls, ClassLoader.getPlatformClassLoader());

        run("secret: svc encrypts, we decrypt (and back)", SvcDiff::secretInterop);
        run("voice packets: svc -> us, byte-identical plaintext", SvcDiff::voicePacketsSvcToUs);
        run("voice packets: us -> svc, svc decodes and re-encodes identically", SvcDiff::voicePacketsUsToSvc);
        run("datagram framing via svc FriendlyByteBuf primitives", SvcDiff::framing);
        run("PlayerState both directions (incl. unicode, groups)", SvcDiff::playerStates);
        run("ClientGroup both directions (all types)", SvcDiff::clientGroups);
        run("voicechat:secret body replayed from SecretPacket.toBytes bytecode", SvcDiff::secretPacketReplay);
        skip("LocationSoundPacket", "needs org.bukkit.Location; covered by spec tests only");
        skip("voicechat:* plugin payload classes", "their static init needs the running plugin; layouts covered by known-answer tests");

        System.out.printf("%n%d passed, %d failed, %d skipped%n", passed, failed, skipped);
        System.exit(failed == 0 ? 0 : 1);
    }

    private static void secretInterop() throws Exception {
        for (int round = 0; round < 50; round++) {
            byte[] key = random(16);
            Object theirs = svcSecret(key);
            Secret ours = Secret.of(key);
            byte[] plain = random(RANDOM.nextInt(1400));
            byte[] fromThem = (byte[]) call(theirs, "encrypt", (Object) plain);
            expectBytes(plain, ours.decrypt(fromThem), "we decrypt svc ciphertext");
            byte[] fromUs = ours.encrypt(plain);
            expectBytes(plain, (byte[]) call(theirs, "decrypt", (Object) fromUs), "svc decrypts our ciphertext");
        }
    }

    private record Case(Object svcPacket, VoicePacket ours) {
    }

    private static List<Case> cases() throws Exception {
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        byte[] opus = random(73);
        byte[] big = random(1275);
        byte[] key = random(16);
        Object svcKey = svcSecret(key);
        return List.of(
                new Case(svcNew("MicPacket", opus, true, 123456789L), new VoicePacket.Mic(opus, 123456789L, true)),
                new Case(svcNew("MicPacket", new byte[0], false, -5L), new VoicePacket.Mic(new byte[0], -5L, false)),
                new Case(svcNew("PlayerSoundPacket", a, b, opus, 42L, true, 24f, null),
                        new VoicePacket.PlayerSound(a, b, opus, 42L, 24f, true, null)),
                new Case(svcNew("PlayerSoundPacket", a, a, big, Long.MAX_VALUE, false, 48f, "music"),
                        new VoicePacket.PlayerSound(a, a, big, Long.MAX_VALUE, 48f, false, "music")),
                new Case(svcNew("GroupSoundPacket", b, a, opus, 7L, null), new VoicePacket.GroupSound(b, a, opus, 7L, null)),
                new Case(svcNew("GroupSoundPacket", b, a, opus, 7L, "radio"), new VoicePacket.GroupSound(b, a, opus, 7L, "radio")),
                new Case(svcNew("AuthenticatePacket", a, svcKey), new VoicePacket.Authenticate(a, Secret.of(key))),
                new Case(svcNew("AuthenticateAckPacket"), new VoicePacket.AuthenticateAck()),
                new Case(svcNew("PingPacket", b, 1_700_000_000_000L), new VoicePacket.Ping(b, 1_700_000_000_000L)),
                new Case(svcNew("KeepAlivePacket"), new VoicePacket.KeepAlive()),
                new Case(svcNew("ConnectionCheckPacket"), new VoicePacket.ConnectionCheck()),
                new Case(svcNew("ConnectionCheckAckPacket"), new VoicePacket.ConnectionCheckAck()));
    }

    private static void voicePacketsSvcToUs() throws Exception {
        byte[] key = random(16);
        Object theirKey = svcSecret(key);
        Secret ourKey = Secret.of(key);
        for (Case c : cases()) {
            Object message = svc.loadClass(COMMON + "NetworkMessage").getConstructor(svc.loadClass(COMMON + "Packet"))
                    .newInstance(c.svcPacket());
            byte[] encrypted = (byte[]) call(message, "write", theirKey);
            VoicePacket decoded = VoiceFrame.open(ourKey, encrypted);
            expectBytes(VoicePacket.encodePlain(c.ours()), VoicePacket.encodePlain(decoded),
                    c.svcPacket().getClass().getSimpleName());
        }
    }

    private static void voicePacketsUsToSvc() throws Exception {
        byte[] key = random(16);
        Object theirKey = svcSecret(key);
        Secret ourKey = Secret.of(key);
        Method readFromBytes = svc.loadClass(COMMON + "NetworkMessage").getDeclaredMethod("readFromBytes",
                java.net.SocketAddress.class, svc.loadClass(COMMON + "Secret"), byte[].class, long.class);
        readFromBytes.setAccessible(true);
        for (Case c : cases()) {
            byte[] encrypted = ourKey.encrypt(VoicePacket.encodePlain(c.ours()));
            Object message = readFromBytes.invoke(null, new InetSocketAddress("127.0.0.1", 1), theirKey, encrypted, 0L);
            if (message == null) {
                throw new AssertionError("svc rejected our " + c.ours().getClass().getSimpleName());
            }
            Object packet = call(message, "getPacket");
            expect(c.svcPacket().getClass().getName(), packet.getClass().getName(), "packet id maps to the same class");
            Object buf = svcBuffer();
            call(packet, "toBytes", buf);
            byte[] ourPlain = VoicePacket.encodePlain(c.ours());
            expectBytes(Arrays.copyOfRange(ourPlain, 1, ourPlain.length), readAll(buf),
                    "svc re-encodes our " + c.ours().getClass().getSimpleName() + " identically");
        }
    }

    private static void framing() throws Exception {
        byte[] key = random(16);
        Object theirKey = svcSecret(key);
        Secret ourKey = Secret.of(key);
        UUID player = UUID.randomUUID();
        VoicePacket.Mic mic = new VoicePacket.Mic(random(60), 9, false);

        Object message = svc.loadClass(COMMON + "NetworkMessage").getConstructor(svc.loadClass(COMMON + "Packet"))
                .newInstance(svcNew("MicPacket", mic.opus(), false, 9L));
        byte[] encrypted = (byte[]) call(message, "write", theirKey);
        Object out = svcBuffer();
        call(out, "writeByte", -1);
        call(out, "writeUUID", player);
        call(out, "writeByteArray", (Object) encrypted);
        byte[] datagram = readAll(out);
        VoiceFrame.ServerBound parsed = VoiceFrame.parseServerBound(datagram, 0, datagram.length);
        expect(player, parsed.player(), "uuid header");
        expectBytes(VoicePacket.encodePlain(mic), VoicePacket.encodePlain(VoiceFrame.open(ourKey, parsed.ciphertext())), "mic body");

        byte[] ours = VoiceFrame.encodeClientBound(ourKey, new VoicePacket.KeepAlive());
        Object in = svcBufferOf(ours);
        expect((byte) -1, call(in, "readByte"), "magic");
        byte[] blob = (byte[]) call(in, "readByteArray", 2048);
        expect(0, call(in, "readableBytes"), "nothing trailing");
        byte[] plain = (byte[]) call(theirKey, "decrypt", (Object) blob);
        expectBytes(new byte[]{8}, plain, "keepalive id");
    }

    private static void playerStates() throws Exception {
        Class<?> type = svc.loadClass(COMMON + "PlayerState");
        String[] names = {"alice", "Notch", "héllo☃ 日本", ""};
        for (String name : names) {
            for (boolean withGroup : new boolean[]{false, true}) {
                UUID id = UUID.randomUUID();
                UUID group = withGroup ? UUID.randomUUID() : null;
                Object theirs = type.getConstructor(UUID.class, String.class, boolean.class, boolean.class)
                        .newInstance(id, name, true, false);
                if (withGroup) {
                    call(theirs, "setGroup", group);
                }
                Object buf = svcBuffer();
                call(theirs, "toBytes", buf);
                byte[] theirBytes = readAll(buf);
                Buf mine = new Buf();
                new PlayerState(true, false, id, name, group).write(mine);
                expectBytes(theirBytes, mine.toByteArray(), "PlayerState '" + name + "' group=" + withGroup);

                Object back = type.getMethod("fromBytes", svc.loadClass("de.maxhenkel.voicechat.util.FriendlyByteBuf"))
                        .invoke(null, svcBufferOf(mine.toByteArray()));
                expect(name, call(back, "getName"), "svc reads our name");
                expect(group, call(back, "getGroup"), "svc reads our group");
            }
        }
    }

    private static void clientGroups() throws Exception {
        Class<?> typeClass = svc.loadClass("de.maxhenkel.voicechat.api.Group$Type");
        Class<?> groupClass = svc.loadClass(COMMON + "ClientGroup");
        for (GroupType type : GroupType.values()) {
            Object theirType = typeClass.getField(type.name()).get(null);
            UUID id = UUID.randomUUID();
            Object theirs = groupClass.getConstructor(UUID.class, String.class, boolean.class, boolean.class, boolean.class, typeClass)
                    .newInstance(id, "crew " + type, true, false, true, theirType);
            Object buf = svcBuffer();
            call(theirs, "toBytes", buf);
            Buf mine = new Buf();
            new ClientGroup(id, "crew " + type, true, false, true, type).write(mine);
            expectBytes(readAll(buf), mine.toByteArray(), "ClientGroup " + type);
            Object back = groupClass.getMethod("fromBytes", svc.loadClass("de.maxhenkel.voicechat.util.FriendlyByteBuf"))
                    .invoke(null, svcBufferOf(mine.toByteArray()));
            expect(theirType, call(back, "getType"), "svc reads our type " + type);
        }
    }

    private static void secretPacketReplay() throws Exception {
        byte[] key = random(16);
        UUID player = UUID.randomUUID();
        Object buf = svcBuffer();
        call(svcSecret(key), "toBytes", buf);
        call(buf, "writeInt", 24454);
        call(buf, "writeUUID", player);
        call(buf, "writeByte", 0);
        call(buf, "writeInt", 1275);
        call(buf, "writeDouble", 48.0);
        call(buf, "writeInt", 1000);
        call(buf, "writeBoolean", true);
        call(buf, "writeUtf", "vc.example.com:24454");
        call(buf, "writeBoolean", false);
        byte[] ours = vcrelay.codec.ControlPayload.encodeBody(new vcrelay.codec.ControlPayload.SecretInfo(Secret.of(key), 24454,
                player, vcrelay.codec.AudioCodec.VOIP, 1275, 48.0, 1000, true, "vc.example.com:24454", false));
        expectBytes(readAll(buf), ours, "voicechat:secret body");
    }

    private static Object svcSecret(byte[] key) throws Exception {
        return svc.loadClass(COMMON + "Secret").getMethod("fromBytes", byte[].class).invoke(null, (Object) key);
    }

    private static Object svcNew(String simpleName, Object... args) throws Exception {
        Class<?> type = svc.loadClass(COMMON + simpleName);
        for (Constructor<?> constructor : type.getConstructors()) {
            if (compatible(constructor.getParameterTypes(), args)) {
                return constructor.newInstance(args);
            }
        }
        throw new NoSuchMethodException(simpleName + " constructor for " + Arrays.toString(args));
    }

    private static Object svcBuffer() throws Exception {
        Object raw = svc.loadClass("io.netty.buffer.Unpooled").getMethod("buffer").invoke(null);
        return wrapFriendly(raw);
    }

    private static Object svcBufferOf(byte[] bytes) throws Exception {
        Object raw = svc.loadClass("io.netty.buffer.Unpooled").getMethod("wrappedBuffer", byte[].class).invoke(null, (Object) bytes);
        return wrapFriendly(raw);
    }

    private static Object wrapFriendly(Object byteBuf) throws Exception {
        Class<?> friendly = svc.loadClass("de.maxhenkel.voicechat.util.FriendlyByteBuf");
        return friendly.getConstructor(svc.loadClass("io.netty.buffer.ByteBuf")).newInstance(byteBuf);
    }

    private static byte[] readAll(Object buf) throws Exception {
        int length = (int) call(buf, "readableBytes");
        byte[] out = new byte[length];
        call(buf, "readBytes", (Object) out);
        return out;
    }

    private static Object call(Object target, String name, Object... args) throws Exception {
        for (Method method : target.getClass().getMethods()) {
            if (method.getName().equals(name) && !Modifier.isStatic(method.getModifiers()) && !method.isBridge()
                    && compatible(method.getParameterTypes(), args)) {
                try {
                    return method.invoke(target, args);
                } catch (java.lang.reflect.InvocationTargetException e) {
                    throw e.getCause() instanceof Exception ex ? ex : new RuntimeException(e.getCause());
                }
            }
        }
        throw new NoSuchMethodException(target.getClass().getSimpleName() + "." + name + Arrays.toString(args));
    }

    private static boolean compatible(Class<?>[] params, Object[] args) {
        if (params.length != args.length) {
            return false;
        }
        for (int i = 0; i < params.length; i++) {
            Class<?> p = params[i];
            Object a = args[i];
            if (a == null) {
                if (p.isPrimitive()) {
                    return false;
                }
                continue;
            }
            Class<?> boxed = p.isPrimitive() ? box(p) : p;
            if (!boxed.isInstance(a)) {
                return false;
            }
        }
        return true;
    }

    private static Class<?> box(Class<?> primitive) {
        return switch (primitive.getName()) {
            case "int" -> Integer.class;
            case "long" -> Long.class;
            case "boolean" -> Boolean.class;
            case "float" -> Float.class;
            case "double" -> Double.class;
            case "byte" -> Byte.class;
            case "short" -> Short.class;
            case "char" -> Character.class;
            default -> throw new IllegalArgumentException(primitive.getName());
        };
    }

    @FunctionalInterface
    private interface Body {
        void run() throws Exception;
    }

    private static void run(String name, Body body) {
        try {
            body.run();
            passed++;
            System.out.println("  PASS " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("  FAIL " + name + ": " + t);
            t.printStackTrace(System.out);
        }
    }

    private static void skip(String name, String why) {
        skipped++;
        System.out.println("  SKIP " + name + " (" + why + ")");
    }

    private static void expect(Object expected, Object actual, String what) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(what + ": expected <" + expected + "> but was <" + actual + ">");
        }
    }

    private static void expectBytes(byte[] expected, byte[] actual, String what) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(what + ":\n    svc/expected " + HexFormat.of().formatHex(expected)
                    + "\n    ours/actual  " + HexFormat.of().formatHex(actual));
        }
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }
}
