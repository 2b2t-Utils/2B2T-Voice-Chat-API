package vcrelay.relay;

import vcrelay.codec.ClientGroup;
import vcrelay.codec.ControlPayload;
import vcrelay.codec.GroupType;
import vcrelay.codec.PlayerState;
import vcrelay.codec.Secret;
import vcrelay.codec.SvcConstants;
import vcrelay.codec.VoicePacket;

import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

final class Relay {
    record Outgoing(SocketAddress address, Secret secret, VoicePacket packet) {
    }

    private static final Pattern GROUP_TEXT = Pattern.compile(SvcConstants.GROUP_REGEX);
    private static final long UNCONNECTED_TIMEOUT_MS = 30_000;
    static final long MIC_RESTART_WINDOW = 50;
    private final ReplayFilter replays = new ReplayFilter();
    final java.util.concurrent.atomic.AtomicLong replayed = new java.util.concurrent.atomic.AtomicLong();
    final java.util.concurrent.atomic.AtomicLong overBudget = new java.util.concurrent.atomic.AtomicLong();
    final java.util.concurrent.atomic.AtomicLong e2eForwarded = new java.util.concurrent.atomic.AtomicLong();
    final java.util.concurrent.atomic.AtomicLong e2eDropped = new java.util.concurrent.atomic.AtomicLong();

    private final RelayConfig config;
    private final java.util.function.Predicate<UUID> voiceAllowed;
    private final Map<UUID, Player> players = new HashMap<>();
    private final Map<String, Scope> scopes = new HashMap<>();
    private int voicePort;
    private String voiceHost;

    Relay(RelayConfig config) {
        this(config, uuid -> true);
    }

    Relay(RelayConfig config, java.util.function.Predicate<UUID> voiceAllowed) {
        this.config = config;
        this.voiceAllowed = voiceAllowed;
    }

    synchronized void setVoiceEndpoint(String host, int port) {
        this.voiceHost = host;
        this.voicePort = port;
    }

    private final class Player {
        final UUID uuid;
        final String name;
        final ControlSession session;
        final Scope scope;
        final RateLimiter micLimit = new RateLimiter(config.micPacketsPerSecond, config.micPacketsPerSecond);
        final RateLimiter voiceLimit = new RateLimiter(config.micPacketsPerSecond + 25, (config.micPacketsPerSecond + 25) * 2);
        final RateLimiter groupLimit = new RateLimiter(1, 3);
        final RateLimiter e2eLimit = new RateLimiter(config.e2eEntriesPerSecond, config.e2eEntriesPerSecond * 4);

        Secret secret;
        VoiceConn conn;
        boolean disabled;
        UUID groupId;
        Map<UUID, Float> visible = Map.of();
        long visibleAt;
        boolean statesInitialized;
        boolean presenceNotified;
        final Map<UUID, PlayerState> known = new HashMap<>();

        Player(ControlSession session, Scope scope) {
            this.uuid = session.uuid();
            this.name = session.name();
            this.session = session;
            this.scope = scope;
        }

        boolean connected() {
            return conn != null && conn.connected;
        }

        boolean canHear() {
            return connected() && !disabled && secret != null;
        }

        Float distanceTo(UUID other, long now) {
            if (now - visibleAt > config.visibilityMaxAgeMs) {
                return null;
            }
            return visible.get(other);
        }
    }

    private static final class VoiceConn {
        final SocketAddress address;
        final long createdAt;
        boolean connected;
        long lastKeepAlive;
        long micHighest = -1;
        long micSeen;

        boolean acceptMic(long seq) {
            if (seq < 0) {
                return false;
            }
            if (seq > micHighest) {
                long shift = seq - micHighest;
                micSeen = shift >= 64 ? 0 : micSeen << shift;
                micSeen |= 1;
                micHighest = seq;
                return true;
            }
            long age = micHighest - seq;
            if (age < 64) {
                long bit = 1L << age;
                if ((micSeen & bit) != 0) {
                    return false;
                }
                micSeen |= bit;
                return true;
            }
            if (seq < MIC_RESTART_WINDOW) {
                micHighest = seq;
                micSeen = 1;
                return true;
            }
            return false;
        }

        VoiceConn(SocketAddress address, long now) {
            this.address = address;
            this.createdAt = now;
            this.lastKeepAlive = now;
        }
    }

    private static final class Scope {
        final String server;
        final Map<UUID, Player> members = new LinkedHashMap<>();
        final Map<UUID, Group> groups = new LinkedHashMap<>();

        Scope(String server) {
            this.server = server;
        }
    }

    private static final class Group {
        final UUID id;
        final String name;
        final String password;
        final GroupType type;
        final Set<UUID> members = new LinkedHashSet<>();

        Group(UUID id, String name, String password, GroupType type) {
            this.id = id;
            this.name = name;
            this.password = password;
            this.type = type;
        }

        ClientGroup toClient() {
            return new ClientGroup(id, name, password != null, false, false, type);
        }

        boolean passwordMatches(String attempt) {
            if (password == null) {
                return true;
            }
            if (attempt == null) {
                return false;
            }
            return MessageDigest.isEqual(password.getBytes(StandardCharsets.UTF_8), attempt.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static long now() {
        return System.nanoTime() / 1_000_000L;
    }

    synchronized void onAuthenticated(ControlSession session) {
        Player existing = players.get(session.uuid());
        if (existing != null) {
            removePlayer(existing);
            existing.session.sendError("replaced", "logged in to the relay from somewhere else");
            existing.session.close(4000, "replaced");
        }
        Scope scope = scopes.computeIfAbsent(session.mcServer(), Scope::new);
        Player player = new Player(session, scope);
        players.put(player.uuid, player);
        scope.members.put(player.uuid, player);
    }

    synchronized void onSessionClosed(ControlSession session) {
        Player player = players.get(session.uuid());
        if (player != null && player.session == session) {
            removePlayer(player);
        }
    }

    private void removePlayer(Player player) {
        players.remove(player.uuid);
        Scope scope = player.scope;
        scope.members.remove(player.uuid);
        player.conn = null;
        player.secret = null;
        if (player.groupId != null) {
            Group group = scope.groups.get(player.groupId);
            if (group != null) {
                group.members.remove(player.uuid);
            }
            player.groupId = null;
        }
        cleanupGroups(scope);
        syncScope(scope, now());
        if (scope.members.isEmpty() && scope.groups.isEmpty()) {
            scopes.remove(scope.server);
        }
    }

    synchronized void onControl(ControlSession session, ControlPayload payload) {
        Player player = players.get(session.uuid());
        if (player == null || player.session != session) {
            return;
        }
        switch (payload) {
            case ControlPayload.RequestSecret request -> onRequestSecret(player, request);
            case ControlPayload.UpdateState update -> {
                if (player.disabled != update.disabled()) {
                    player.disabled = update.disabled(); // routing obeys this at once
                }
            }
            case ControlPayload.CreateGroup create -> {
                if (groupBudget(player)) {
                    onCreateGroup(player, create);
                }
            }
            case ControlPayload.JoinGroup join -> {
                if (groupBudget(player)) {
                    onJoinGroup(player, join);
                }
            }
            case ControlPayload.LeaveGroup ignored -> {
                if (groupBudget(player)) {
                    leaveGroup(player, true);
                }
            }
            case ControlPayload.Visible visible -> onVisible(player, visible);
            case ControlPayload.E2e e2e -> onE2e(player, e2e);
            default -> session.sendError("unexpected", "unexpected message on " + payload.channel());
        }
    }

    private void onRequestSecret(Player player, ControlPayload.RequestSecret request) {
        if (request.compatibilityVersion() != SvcConstants.COMPATIBILITY_VERSION) {
            player.session.sendError("incompatible_version", "relay speaks Simple Voice Chat compatibility version "
                    + SvcConstants.COMPATIBILITY_VERSION + " (2.6.x), your mod sent " + request.compatibilityVersion());
            return;
        }
        boolean wasConnected = player.connected();
        player.secret = Secret.random();
        player.conn = null;
        player.session.send(new ControlPayload.SecretInfo(player.secret, voicePort, player.uuid, config.codec, config.mtu,
                config.voiceDistance, config.keepAliveMs, config.groupsEnabled, voiceHost, config.allowRecording));

        long now = now();
        Map<UUID, PlayerState> desired = desiredStates(player, now);
        player.known.clear();
        player.known.putAll(desired);
        player.statesInitialized = true;
        player.session.send(new ControlPayload.States(new ArrayList<>(desired.values())));
        if (config.groupsEnabled) {
            for (Group group : player.scope.groups.values()) {
                player.session.send(new ControlPayload.AddGroup(group.toClient()));
            }
        }
        if (wasConnected) {
            syncScope(player.scope, now);
        }
    }

    private void onVisible(Player player, ControlPayload.Visible report) {
        Map<UUID, Float> visible = new HashMap<>();
        for (ControlPayload.Seen seen : report.players()) {
            if (visible.size() >= config.visibilityMaxEntries) {
                break;
            }
            float distance = seen.distance();
            if (seen.player().equals(player.uuid) || !Float.isFinite(distance) || distance < 0) {
                continue;
            }
            visible.put(seen.player(), distance);
        }
        player.visible = Collections.unmodifiableMap(visible);
        player.visibleAt = now();
    }

    // key traffic for end-to-end voice. the relay can't read it and only passes it between two players who both report
    // each other right now, so nobody can spam a player who isn't actually near them
    private void onE2e(Player player, ControlPayload.E2e message) {
        long now = now();
        for (ControlPayload.E2eEntry entry : message.entries()) {
            if (!player.e2eLimit.tryAcquire()) {
                e2eDropped.addAndGet(1);
                continue;
            }
            Player target = player.scope.members.get(entry.peer());
            if (target == null || target == player || !target.statesInitialized
                    || player.distanceTo(target.uuid, now) == null || target.distanceTo(player.uuid, now) == null) {
                e2eDropped.incrementAndGet();
                continue;
            }
            target.session.send(new ControlPayload.E2e(List.of(new ControlPayload.E2eEntry(player.uuid, entry.blob()))));
            e2eForwarded.incrementAndGet();
        }
    }

    // every group change is sent to everyone on the server: one player can't make the relay do it 40 times a second
    private boolean groupBudget(Player player) {
        if (player.groupLimit.tryAcquire()) {
            return true;
        }
        player.session.sendError("rate_limited", "group changes are limited to one a second");
        return false;
    }

    private void onCreateGroup(Player player, ControlPayload.CreateGroup create) {
        if (!config.groupsEnabled) {
            player.session.sendError("groups_disabled", "groups are disabled on this relay");
            return;
        }
        String password = create.password() == null || create.password().isEmpty() ? null : create.password();
        if (!GROUP_TEXT.matcher(create.name()).matches() || (password != null && !GROUP_TEXT.matcher(password).matches())) {
            player.session.sendError("invalid_group", "invalid group name or password");
            return;
        }
        Scope scope = player.scope;
        if (scope.groups.size() >= config.maxGroupsPerServer) {
            player.session.sendError("too_many_groups", "group limit reached for this server");
            return;
        }
        Group group = new Group(UUID.randomUUID(), create.name(), password, create.type());
        scope.groups.put(group.id, group);
        ControlPayload.AddGroup announce = new ControlPayload.AddGroup(group.toClient());
        for (Player member : scope.members.values()) {
            if (member.statesInitialized) {
                member.session.send(announce);
            }
        }
        joinGroup(player, group);
    }

    private void onJoinGroup(Player player, ControlPayload.JoinGroup join) {
        if (!config.groupsEnabled) {
            return;
        }
        Group group = player.scope.groups.get(join.group());
        if (group == null) {
            player.session.sendError("unknown_group", "that group no longer exists");
            return;
        }
        if (!group.passwordMatches(join.password())) {
            player.session.send(new ControlPayload.JoinedGroup(null, true));
            return;
        }
        joinGroup(player, group);
    }

    private void joinGroup(Player player, Group group) {
        if (group.id.equals(player.groupId)) {
            player.session.send(new ControlPayload.JoinedGroup(group.id, false));
            return;
        }
        UUID previous = player.groupId;
        group.members.add(player.uuid);
        player.groupId = group.id;
        if (previous != null) {
            Group old = player.scope.groups.get(previous);
            if (old != null) {
                old.members.remove(player.uuid);
            }
        }
        player.session.send(new ControlPayload.JoinedGroup(group.id, false));
        cleanupGroups(player.scope);
        syncScope(player.scope, now());
    }

    private void leaveGroup(Player player, boolean notify) {
        if (player.groupId == null) {
            if (notify) {
                player.session.send(new ControlPayload.JoinedGroup(null, false));
            }
            return;
        }
        Group group = player.scope.groups.get(player.groupId);
        if (group != null) {
            group.members.remove(player.uuid);
        }
        player.groupId = null;
        if (notify) {
            player.session.send(new ControlPayload.JoinedGroup(null, false));
        }
        cleanupGroups(player.scope);
        syncScope(player.scope, now());
    }

    private void cleanupGroups(Scope scope) {
        List<UUID> removed = new ArrayList<>();
        scope.groups.values().removeIf(group -> {
            if (group.members.isEmpty()) {
                removed.add(group.id);
                return true;
            }
            return false;
        });
        for (UUID id : removed) {
            ControlPayload.RemoveGroup remove = new ControlPayload.RemoveGroup(id);
            for (Player member : scope.members.values()) {
                if (member.statesInitialized) {
                    member.session.send(remove);
                }
            }
        }
    }

    private Map<UUID, PlayerState> desiredStates(Player viewer, long now) {
        Set<UUID> candidates = new HashSet<>();
        candidates.add(viewer.uuid);
        if (now - viewer.visibleAt <= config.visibilityMaxAgeMs) {
            candidates.addAll(viewer.visible.keySet());
        }
        if (viewer.groupId != null) {
            Group group = viewer.scope.groups.get(viewer.groupId);
            if (group != null) {
                candidates.addAll(group.members);
            }
        }
        Map<UUID, PlayerState> desired = new LinkedHashMap<>();
        for (UUID id : candidates) {
            Player subject = viewer.scope.members.get(id);
            if (subject == null) {
                continue;
            }
            boolean sameGroup = subject.groupId != null && subject.groupId.equals(viewer.groupId);
            boolean mutual = viewer.distanceTo(subject.uuid, now) != null && subject.distanceTo(viewer.uuid, now) != null;
            if (subject != viewer && !sameGroup && !mutual) {
                continue;
            }
            UUID shownGroup = (subject == viewer || sameGroup) ? subject.groupId : null;
            desired.put(id, new PlayerState(subject.disabled, !subject.connected(), subject.uuid, subject.name, shownGroup));
        }
        return desired;
    }

    private void syncStates(Player viewer, long now) {
        if (!viewer.statesInitialized) {
            return;
        }
        Map<UUID, PlayerState> desired = desiredStates(viewer, now);
        for (Map.Entry<UUID, PlayerState> entry : desired.entrySet()) {
            if (!entry.getValue().equals(viewer.known.get(entry.getKey()))) {
                viewer.session.send(new ControlPayload.State(entry.getValue()));
            }
        }
        for (UUID id : viewer.known.keySet()) {
            if (!desired.containsKey(id)) {
                viewer.session.send(new ControlPayload.RemoveState(id));
            }
        }
        viewer.known.clear();
        viewer.known.putAll(desired);
    }

    private void syncScope(Scope scope, long now) {
        for (Player member : scope.members.values()) {
            syncStates(member, now);
        }
    }

    synchronized void tickStates() {
        long now = now();
        for (Scope scope : scopes.values()) {
            syncScope(scope, now);
        }
        for (Player player : players.values()) {
            if (!player.connected()) {
                continue;
            }
            boolean allowed = voiceAllowed.test(player.uuid);
            if (!allowed && !player.presenceNotified) {
                player.presenceNotified = true;
                player.session.sendError("not_on_2b2t", "voice turns on once you're on 2b2t's main server (not in the queue)");
            } else if (allowed) {
                player.presenceNotified = false;
            }
        }
    }

    synchronized Secret secretFor(UUID player) {
        Player p = players.get(player);
        return p == null ? null : p.secret;
    }

    synchronized List<Outgoing> onVoicePacket(UUID headerPlayer, Secret usedSecret, VoicePacket packet, SocketAddress from,
                                              byte[] ivAndCiphertext) {
        Player player = players.get(headerPlayer);
        if (player == null || player.secret != usedSecret) {
            return List.of();
        }
        boolean fromBound = player.conn == null ? packet instanceof VoicePacket.Authenticate : player.conn.address.equals(from);
        if (!fromBound) {
            return List.of();
        }
        if (!player.voiceLimit.tryAcquire()) {
            overBudget.incrementAndGet();
            return List.of();
        }
        if (!replays.firstSeen(ivAndCiphertext)) {
            replayed.incrementAndGet();
            return List.of();
        }
        long now = now();
        switch (packet) {
            case VoicePacket.Authenticate auth -> {
                if (!auth.player().equals(player.uuid) || !player.secret.matches(auth.secret())) {
                    return List.of();
                }
                if (player.conn == null) {
                    if (voiceSessionsTo(from) >= config.voiceSessionsPerIp) {
                        return List.of();
                    }
                    player.conn = new VoiceConn(from, now);
                    Log.debug("%s authenticated voice from %s", player.name, from);
                }
                return List.of(new Outgoing(player.conn.address, player.secret, new VoicePacket.AuthenticateAck()));
            }
            case VoicePacket.ConnectionCheck ignored -> {
                if (player.conn == null || !player.conn.address.equals(from)) {
                    return List.of();
                }
                player.conn.lastKeepAlive = now;
                if (!player.conn.connected) {
                    player.conn.connected = true;
                    Log.info("%s connected to voice", player.name);
                    syncScope(player.scope, now);
                }
                return List.of(new Outgoing(player.conn.address, player.secret, new VoicePacket.ConnectionCheckAck()));
            }
            default -> {
            }
        }
        if (!player.connected() || !player.conn.address.equals(from)) {
            return List.of();
        }
        switch (packet) {
            case VoicePacket.Mic mic -> {
                if (!player.conn.acceptMic(mic.sequence())) {
                    return List.of(); // duplicate or replayed
                }
                return routeMic(player, mic, now);
            }
            case VoicePacket.KeepAlive ignored -> player.conn.lastKeepAlive = now;
            default -> {
            }
        }
        return List.of();
    }

    private int voiceSessionsTo(SocketAddress to) {
        if (!(to instanceof java.net.InetSocketAddress target)) {
            return 0;
        }
        int count = 0;
        for (Player p : players.values()) {
            if (p.conn != null && p.conn.address instanceof java.net.InetSocketAddress bound
                    && bound.getAddress().equals(target.getAddress())) {
                count++;
            }
        }
        return count;
    }

    private List<Outgoing> routeMic(Player sender, VoicePacket.Mic mic, long now) {
        if (sender.disabled || mic.opus().length > SvcConstants.MAX_OPUS_PAYLOAD || !sender.micLimit.tryAcquire()
                || !voiceAllowed.test(sender.uuid)) {
            return List.of();
        }
        Scope scope = sender.scope;
        List<Outgoing> out = new ArrayList<>();
        Group group = sender.groupId == null ? null : scope.groups.get(sender.groupId);
        if (group != null) {
            VoicePacket.GroupSound sound = new VoicePacket.GroupSound(sender.uuid, sender.uuid, mic.opus(), mic.sequence(), null);
            for (UUID id : group.members) {
                Player listener = scope.members.get(id);
                if (listener != null && listener != sender && listener.canHear() && voiceAllowed.test(listener.uuid)) {
                    out.add(new Outgoing(listener.conn.address, listener.secret, sound));
                }
            }
            if (group.type != GroupType.OPEN) {
                return out;
            }
        }
        if (now - sender.visibleAt > config.visibilityMaxAgeMs) {
            return out;
        }
        float range = (float) (mic.whispering() ? config.whisperDistance : config.voiceDistance);
        VoicePacket.PlayerSound sound = new VoicePacket.PlayerSound(sender.uuid, sender.uuid, mic.opus(), mic.sequence(),
                range, mic.whispering(), null);
        for (UUID id : sender.visible.keySet()) {
            Player listener = scope.members.get(id);
            if (listener == null || !listener.canHear() || !voiceAllowed.test(listener.uuid)) {
                continue;
            }
            if (group != null && group.id.equals(listener.groupId)) {
                continue; // already got the group stream
            }
            if (listener.groupId != null) {
                Group listenerGroup = scope.groups.get(listener.groupId);
                if (listenerGroup != null && listenerGroup.type == GroupType.ISOLATED) {
                    continue;
                }
            }
            Float distance = listener.distanceTo(sender.uuid, now);
            Float seenBySender = sender.distanceTo(listener.uuid, now);
            if (distance == null || distance > range || seenBySender == null || seenBySender > range) {
                continue;
            }
            out.add(new Outgoing(listener.conn.address, listener.secret, sound));
        }
        return out;
    }

    synchronized List<Outgoing> tickKeepAlive() {
        long now = now();
        long timeout = config.keepAliveMs * 10L;
        List<Outgoing> out = new ArrayList<>();
        Set<Scope> changed = new HashSet<>();
        for (Player player : players.values()) {
            VoiceConn conn = player.conn;
            if (conn == null) {
                continue;
            }
            if (!conn.connected) {
                if (now - conn.createdAt > UNCONNECTED_TIMEOUT_MS) {
                    player.conn = null;
                }
                continue;
            }
            if (now - conn.lastKeepAlive > timeout) {
                Log.info("%s voice timed out", player.name);
                player.conn = null;
                changed.add(player.scope);
                continue;
            }
            out.add(new Outgoing(conn.address, player.secret, new VoicePacket.KeepAlive()));
        }
        for (Scope scope : changed) {
            syncScope(scope, now);
        }
        return out;
    }

    record Stats(int players, int voiceConnected, int scopes, int groups) {
    }

    synchronized Stats stats() {
        int connected = 0;
        for (Player player : players.values()) {
            if (player.connected()) {
                connected++;
            }
        }
        int groups = 0;
        for (Scope scope : scopes.values()) {
            groups += scope.groups.size();
        }
        return new Stats(players.size(), connected, scopes.size(), groups);
    }
}
