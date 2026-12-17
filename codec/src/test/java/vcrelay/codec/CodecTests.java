package vcrelay.codec;

import vcrelay.testkit.Check;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public final class CodecTests {
    private static final UUID U1 = UUID.fromString("00112233-4455-6677-8899-aabbccddeeff");
    private static final UUID U2 = UUID.fromString("ffeeddcc-bbaa-9988-7766-554433221100");

    private CodecTests() {
    }

    public static void testVarIntKnownVectors() {
        int[] values = {0, 1, 127, 128, 255, 25565, 2097151, Integer.MAX_VALUE, -1};
        String[] encoded = {"00", "01", "7f", "8001", "ff01", "ddc701", "ffff7f", "ffffffff07", "ffffffff0f"};
        for (int i = 0; i < values.length; i++) {
            byte[] bytes = new Buf().writeVarInt(values[i]).toByteArray();
            Check.bytes(Check.unhex(encoded[i]), bytes, "varint " + values[i]);
            Check.equal(values[i], Buf.wrap(bytes).readVarInt(), "varint decode " + values[i]);
        }
        Check.throwsA(CodecException.class, () -> Buf.wrap(Check.unhex("ffffffffff01")).readVarInt(), "6-byte varint");
    }

    public static void testUuidIsMostSignificantLongFirst() {
        byte[] bytes = new Buf().writeUuid(U1).toByteArray();
        Check.bytes(Check.unhex("00112233445566778899aabbccddeeff"), bytes, "uuid layout");
        Check.equal(U1, Buf.wrap(bytes).readUuid(), "uuid round trip");
    }

    public static void testPrimitivesAreBigEndian() {
        byte[] bytes = new Buf().writeShort(0x0102).writeInt(0x03040506).writeLong(0x0708090a0b0c0d0eL)
                .writeFloat(48f).writeDouble(48.0).writeBoolean(true).toByteArray();
        Check.bytes(Check.unhex("0102 03040506 0708090a0b0c0d0e 42400000 4048000000000000 01"), bytes, "layout");
        Buf buf = Buf.wrap(bytes);
        Check.equal((short) 0x0102, buf.readShort(), "short");
        Check.equal(0x03040506, buf.readInt(), "int");
        Check.equal(0x0708090a0b0c0d0eL, buf.readLong(), "long");
        Check.equal(48f, buf.readFloat(), "float");
        Check.equal(48.0, buf.readDouble(), "double");
        Check.equal(true, buf.readBoolean(), "bool");
        Check.equal(0, buf.readableBytes(), "fully consumed");
    }

    public static void testUtfRulesMatchSvc() {
        byte[] bytes = new Buf().writeUtf("héllo", 16).toByteArray();
        Check.bytes(Check.unhex("06 68c3a96c6c6f"), bytes, "utf layout (varint byte length + utf-8)");
        Check.equal("héllo", Buf.wrap(bytes).readUtf(16), "utf round trip");
        Check.throwsA(CodecException.class, () -> new Buf().writeUtf("x".repeat(17), 16), "write over max chars");
        byte[] tooLong = new Buf().writeUtf("x".repeat(17), 100).toByteArray();
        Check.throwsA(CodecException.class, () -> Buf.wrap(tooLong).readUtf(16), "read over max chars");
        Check.throwsA(CodecException.class, () -> Buf.wrap(Check.unhex("05 6162")).readUtf(16), "truncated string");
    }

    public static void testByteArrayLimit() {
        byte[] encoded = new Buf().writeByteArray(new byte[10]).toByteArray();
        Check.equal(10, Buf.wrap(encoded).readByteArray(10).length, "at limit");
        Check.throwsA(CodecException.class, () -> Buf.wrap(encoded).readByteArray(9), "over limit");
        Check.throwsA(CodecException.class, () -> Buf.wrap(Check.unhex("0a 0102")).readByteArray(100), "underflow");
    }

    public static void testGcmKnownAnswerVector() {
        Secret secret = Secret.of(new byte[16]);
        byte[] blob = Check.unhex("000000000000000000000000"
                + "0388dace60b6a392f328c2b971b2fe78"
                + "ab6e47d42cec13bdf53a67b21257bddf");
        Check.bytes(new byte[16], secret.decrypt(blob), "IV || ciphertext || tag layout");
    }

    public static void testSecretEncryptDecrypt() {
        Secret secret = Secret.random();
        byte[] plain = "hello voice".getBytes(StandardCharsets.UTF_8);
        byte[] blob = secret.encrypt(plain);
        Check.equal(Secret.IV_SIZE + plain.length + 16, blob.length, "overhead is 12-byte IV + 16-byte tag");
        Check.bytes(plain, secret.decrypt(blob), "round trip");

        Set<String> ivs = new HashSet<>();
        for (int i = 0; i < 64; i++) {
            ivs.add(HexFormat.of().formatHex(secret.encrypt(plain), 0, Secret.IV_SIZE));
        }
        Check.equal(64, ivs.size(), "fresh IV per packet");

        byte[] tampered = blob.clone();
        tampered[tampered.length - 1] ^= 1;
        Check.throwsA(CodecException.class, () -> secret.decrypt(tampered), "tampered tag rejected");
        byte[] tamperedBody = blob.clone();
        tamperedBody[Secret.IV_SIZE] ^= 1;
        Check.throwsA(CodecException.class, () -> secret.decrypt(tamperedBody), "tampered body rejected");
        Check.throwsA(CodecException.class, () -> Secret.random().decrypt(blob), "wrong key rejected");
        Check.throwsA(CodecException.class, () -> secret.decrypt(new byte[27]), "too short rejected");
    }

    public static void testSecretMatchesIsByValue() {
        Secret a = Secret.random();
        Check.isTrue(a.matches(Secret.of(a.toBytes())), "same bytes match");
        Check.isTrue(!a.matches(Secret.random()), "different bytes do not match");
        Check.isTrue(!a.matches(null), "null does not match");
        Check.equal("Secret[redacted]", a.toString(), "toString never leaks the key");
    }

    public static void testMicKnownLayout() {
        VoicePacket.Mic mic = new VoicePacket.Mic(new byte[]{(byte) 0xAA, (byte) 0xBB}, 0x0102030405060708L, true);
        Check.bytes(Check.unhex("01 02aabb 0102030405060708 01"), VoicePacket.encodePlain(mic), "mic plaintext");
    }

    public static void testPlayerSoundKnownLayout() {
        VoicePacket.PlayerSound sound = new VoicePacket.PlayerSound(U1, U2, new byte[]{(byte) 0xCC}, 5, 48f, true, "cat");
        Check.bytes(Check.unhex("02 00112233445566778899aabbccddeeff ffeeddccbbaa99887766554433221100 01cc "
                + "0000000000000005 42400000 03 03636174"), VoicePacket.encodePlain(sound), "player sound plaintext");
        VoicePacket.PlayerSound plain = new VoicePacket.PlayerSound(U1, U2, new byte[0], 0, 24f, false, null);
        Check.bytes(Check.unhex("02 00112233445566778899aabbccddeeff ffeeddccbbaa99887766554433221100 00 "
                + "0000000000000000 41c00000 00"), VoicePacket.encodePlain(plain), "no whisper, no category");
    }

    public static void testAllVoicePacketsRoundTrip() {
        Secret secret = Secret.random();
        List<VoicePacket> packets = List.of(
                new VoicePacket.Mic(new byte[]{1, 2, 3}, 42, false),
                new VoicePacket.Mic(new byte[0], -1, true),
                new VoicePacket.PlayerSound(U1, U2, new byte[]{9}, 7, 48f, true, null),
                new VoicePacket.PlayerSound(U1, U1, new byte[1275], 7, 24f, false, "music"),
                new VoicePacket.GroupSound(U2, U1, new byte[]{4, 5}, 99, null),
                new VoicePacket.GroupSound(U2, U1, new byte[]{4, 5}, 99, "radio"),
                new VoicePacket.LocationSound(U1, U2, 1.5, -64.0, 1e7, new byte[]{6}, 3, 32f, null),
                new VoicePacket.LocationSound(U1, U2, 0, 0, 0, new byte[]{6}, 3, 32f, "x"),
                new VoicePacket.Authenticate(U1, secret),
                new VoicePacket.AuthenticateAck(),
                new VoicePacket.Ping(U2, 1234567890123L),
                new VoicePacket.KeepAlive(),
                new VoicePacket.ConnectionCheck(),
                new VoicePacket.ConnectionCheckAck());
        for (VoicePacket packet : packets) {
            byte[] plain = VoicePacket.encodePlain(packet);
            VoicePacket decoded = VoicePacket.decodePlain(plain);
            Check.equal(packet.getClass(), decoded.getClass(), "type of " + packet.getClass().getSimpleName());
            Check.bytes(plain, VoicePacket.encodePlain(decoded), "round trip of " + packet.getClass().getSimpleName());
        }
        Check.throwsA(CodecException.class, () -> VoicePacket.decodePlain(new byte[]{11}), "unknown id");
        Check.throwsA(CodecException.class, () -> VoicePacket.decodePlain(new byte[]{1, 5, 1}), "truncated mic");
    }

    public static void testVoiceFrameFraming() {
        Secret secret = Secret.random();
        VoicePacket.Mic mic = new VoicePacket.Mic(new byte[]{1, 2, 3}, 1, false);

        byte[] up = VoiceFrame.encodeServerBound(U1, secret, mic);
        Check.equal((byte) 0xFF, up[0], "magic");
        Check.bytes(new Buf().writeUuid(U1).toByteArray(), java.util.Arrays.copyOfRange(up, 1, 17), "clear uuid after magic");
        VoiceFrame.ServerBound parsed = VoiceFrame.parseServerBound(up, 0, up.length);
        Check.equal(U1, parsed.player(), "parsed uuid");
        Check.bytes(VoicePacket.encodePlain(mic), VoicePacket.encodePlain(VoiceFrame.open(secret, parsed.ciphertext())), "server-bound body");

        byte[] down = VoiceFrame.encodeClientBound(secret, new VoicePacket.KeepAlive());
        Check.equal((byte) 0xFF, down[0], "magic");
        int ciphertextLength = Buf.wrap(down, 1, down.length - 1).readVarInt();
        Check.equal(1 + Secret.OVERHEAD, ciphertextLength, "keepalive = 1 id byte + GCM overhead, no uuid");
        Check.isTrue(VoiceFrame.decodeClientBound(secret, down, 0, down.length) instanceof VoicePacket.KeepAlive, "client-bound body");

        byte[] badMagic = up.clone();
        badMagic[0] = 0;
        Check.throwsA(CodecException.class, () -> VoiceFrame.parseServerBound(badMagic, 0, badMagic.length), "bad magic");
        Check.throwsA(CodecException.class, () -> VoiceFrame.decodeClientBound(Secret.random(), down, 0, down.length), "wrong key");
        Check.throwsA(CodecException.class, () -> VoiceFrame.encodeClientBound(secret,
                new VoicePacket.Mic(new byte[2100], 0, false)), "oversize packet refused");
    }

    public static void testSecretInfoKnownLayout() {
        Secret secret = Secret.of(Check.unhex("000102030405060708090a0b0c0d0e0f"));
        ControlPayload.SecretInfo info = new ControlPayload.SecretInfo(secret, 24454, U1, AudioCodec.VOIP, 1275, 48.0,
                1000, true, "vc.example.com:24454", false);
        String host = HexFormat.of().formatHex("vc.example.com:24454".getBytes(StandardCharsets.US_ASCII));
        Check.bytes(Check.unhex("000102030405060708090a0b0c0d0e0f 00005f86 00112233445566778899aabbccddeeff 00 000004fb "
                + "4048000000000000 000003e8 01 14" + host + " 00"), ControlPayload.encodeBody(info), "voicechat:secret body");
    }

    public static void testAllControlPayloadsRoundTrip() {
        UUID group = UUID.randomUUID();
        List<ControlPayload> payloads = List.of(
                new ControlPayload.RequestSecret(SvcConstants.COMPATIBILITY_VERSION),
                new ControlPayload.UpdateState(true),
                new ControlPayload.CreateGroup("crew", null, GroupType.NORMAL),
                new ControlPayload.CreateGroup("crew", "hunter2", GroupType.ISOLATED),
                new ControlPayload.JoinGroup(group, null),
                new ControlPayload.JoinGroup(group, "hunter2"),
                new ControlPayload.LeaveGroup(),
                new ControlPayload.SecretInfo(Secret.random(), 24454, U1, AudioCodec.AUDIO, 1024, 64.0, 1000, false, "", true),
                new ControlPayload.State(new PlayerState(false, true, U1, "alice", null)),
                new ControlPayload.States(List.of(new PlayerState(true, false, U1, "alice", group),
                        new PlayerState(false, false, U2, "bob", null))),
                new ControlPayload.States(List.of()),
                new ControlPayload.RemoveState(U2),
                new ControlPayload.AddGroup(new ClientGroup(group, "crew", true, false, false, GroupType.OPEN)),
                new ControlPayload.RemoveGroup(group),
                new ControlPayload.JoinedGroup(group, false),
                new ControlPayload.JoinedGroup(null, true),
                new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "shim/0.1", "2b2t.org", null),
                new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "shim/0.1", "2b2t.org", "tok"),
                new ControlPayload.Challenge("00ff".repeat(10), "vc.example.com"),
                new ControlPayload.Verify("Notch"),
                new ControlPayload.AuthOk(U1, "Notch", "token", 123L),
                new ControlPayload.Visible(List.of(new ControlPayload.Seen(U1, 3.5f), new ControlPayload.Seen(U2, 47.9f))),
                new ControlPayload.Visible(List.of()),
                new ControlPayload.E2e(List.of(new ControlPayload.E2eEntry(U1, new byte[]{1, 1, 9}),
                        new ControlPayload.E2eEntry(U2, new byte[ControlPayload.E2E_MAX_BLOB]))),
                new ControlPayload.RelayError("auth_failed", "nope"));
        for (ControlPayload payload : payloads) {
            byte[] frame = ControlPayload.encodeFrame(payload);
            ControlPayload decoded = ControlPayload.decodeFrame(frame);
            Check.equal(payload.getClass(), decoded.getClass(), "type of " + payload.channel());
            Check.bytes(frame, ControlPayload.encodeFrame(decoded), "round trip of " + payload.channel());
            if (!(payload instanceof ControlPayload.SecretInfo) && !(payload instanceof ControlPayload.E2e)) {
                Check.equal(payload, decoded, "record equality of " + payload.channel());
            }
        }
        Check.throwsA(CodecException.class, () -> ControlPayload.decodeFrame(new Buf().writeUtf("voicechat:nope").toByteArray()),
                "unknown channel");
        Check.throwsA(CodecException.class, () -> new ControlPayload.E2eEntry(U1, new byte[ControlPayload.E2E_MAX_BLOB + 1]),
                "oversized e2e message");
        Check.throwsA(CodecException.class, () -> new ControlPayload.E2e(List.of()), "empty e2e batch");
        Buf tooMany = new Buf().writeUtf("vcrelay:e2e").writeVarInt(ControlPayload.E2E_MAX_ENTRIES + 1);
        Check.throwsA(CodecException.class, () -> ControlPayload.decodeFrame(tooMany.toByteArray()), "too many e2e entries");
    }

    public static void testGroupTypeDecodeIsLenientLikeStock() {
        Check.equal(GroupType.NORMAL, GroupType.fromId((short) 0), "0");
        Check.equal(GroupType.OPEN, GroupType.fromId((short) 1), "1");
        Check.equal(GroupType.ISOLATED, GroupType.fromId((short) 2), "2");
        Check.equal(GroupType.NORMAL, GroupType.fromId((short) 9), "unknown -> NORMAL");
    }

    public static void testRelayServerIdIsDomainSeparatedAndHostBound() {
        String nonce = "0123456789abcdef0123456789abcdef01234567";
        String id = MojangHash.relayServerId("vc.example.com", nonce);
        Check.equal(MojangHash.serverIdHash("vcrelay-auth:vc.example.com:" + nonce), id, "documented derivation");
        Check.equal(id, MojangHash.relayServerId("VC.EXAMPLE.com.:443", nonce), "host normalized like the relay does");
        Check.isTrue(!id.equals(MojangHash.relayServerId("evil.example", nonce)), "bound to the host");
        Check.isTrue(!id.equals(MojangHash.relayServerId("vc.example.com", nonce.replace('0', '1'))), "bound to the nonce");
        Check.isTrue(!id.equals(MojangHash.serverIdHash(nonce)), "never the raw nonce");
    }

    public static void testDecodersOnlyEverThrowCodecException() {
        java.util.Random random = new java.util.Random(20261216);
        String[] channels = {"vcrelay:auth_ok", "vcrelay:challenge", "vcrelay:error", "vcrelay:hello", "vcrelay:verify",
                "vcrelay:visible", "vcrelay:e2e", "voicechat:add_group", "voicechat:create_group", "voicechat:joined_group",
                "voicechat:leave_group", "voicechat:remove_group", "voicechat:remove_state", "voicechat:request_secret",
                "voicechat:secret", "voicechat:set_group", "voicechat:state", "voicechat:states", "voicechat:update_state"};
        java.util.List<byte[]> seeds = java.util.List.of(
                ControlPayload.encodeFrame(new ControlPayload.Hello(ControlPayload.RELAY_PROTOCOL_VERSION, "x/1", "2b2t.org", "tok")),
                ControlPayload.encodeFrame(new ControlPayload.States(java.util.List.of(
                        new PlayerState(false, false, UUID.randomUUID(), "alice", null)))),
                ControlPayload.encodeFrame(new ControlPayload.Visible(java.util.List.of(new ControlPayload.Seen(UUID.randomUUID(), 5f)))),
                ControlPayload.encodeFrame(new ControlPayload.E2e(java.util.List.of(
                        new ControlPayload.E2eEntry(UUID.randomUUID(), new byte[]{1, 1, 2, 3})))));
        Secret secret = Secret.random();
        long start = System.nanoTime();
        int inputs = 0;
        for (int i = 0; i < 50_000; i++) {
            byte[] junk = new byte[random.nextInt(i % 10 == 0 ? 4000 : 64)];
            random.nextBytes(junk);
            if (i % 3 == 0) {
                byte[] seed = seeds.get(i % seeds.size());
                junk = java.util.Arrays.copyOf(seed, Math.max(1, seed.length + random.nextInt(9) - 4));
                for (int m = 0; m < 1 + random.nextInt(4); m++) {
                    junk[random.nextInt(junk.length)] = (byte) random.nextInt(256);
                }
            }
            byte[] input = junk;
            onlyCodecException(() -> ControlPayload.decodeFrame(input));
            onlyCodecException(() -> ControlPayload.decodeBody(channels[input.length % channels.length], Buf.wrap(input)));
            onlyCodecException(() -> VoicePacket.decodePlain(input));
            onlyCodecException(() -> VoiceFrame.parseServerBound(input, 0, input.length));
            onlyCodecException(() -> VoiceFrame.decodeClientBound(secret, input, 0, input.length));
            onlyCodecException(() -> VoiceFrame.open(secret, input));
            inputs += 6;
        }
        long ms = (System.nanoTime() - start) / 1_000_000;
        Check.isTrue(ms < 20_000, inputs + " decodes took " + ms + " ms (no slow paths)");
    }

    private static void onlyCodecException(Runnable decode) {
        try {
            decode.run();
        } catch (CodecException expected) {
            // the only acceptable failure
        } catch (RuntimeException | Error e) {
            throw new AssertionError("decoder threw " + e + " instead of CodecException", e);
        }
    }

    public static void testMojangServerIdHashVectors() {
        Check.equal("4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48", MojangHash.serverIdHash("Notch"), "Notch");
        Check.equal("-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1", MojangHash.serverIdHash("jeb_"), "jeb_ (negative)");
        Check.equal("88e16a1019277b15d58faf0541e11910eb756f6", MojangHash.serverIdHash("simon"), "simon (leading zero dropped)");
    }
}
