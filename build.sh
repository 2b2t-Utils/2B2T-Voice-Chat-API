#!/usr/bin/env bash
# Zero-dependency build (JDK 21+ only, nothing downloaded).
#   ./build.sh          compile + package build/vcrelay.jar (the relay)
#   ./build.sh test     ... and run the test suite (codec, relay, client core)
#   ./build.sh diff <voicechat-bukkit.jar> <netty jar>...
#                       ... and cross-check the codec against SVC's own classes
#                       (netty-buffer, netty-common, netty-codec-base 4.2.x from any .minecraft/libraries)
set -euo pipefail
cd "$(dirname "$0")"

JAVAC_FLAGS=(--release 21 -encoding UTF-8 -Xlint:all,-serial)
OUT=build
rm -rf "$OUT/classes"
mkdir -p "$OUT/classes/main" "$OUT/classes/test" "$OUT/classes/diff"

find codec/src/main/java relay/src/main/java -name '*.java' > "$OUT/main-sources.txt"
javac "${JAVAC_FLAGS[@]}" -d "$OUT/classes/main" @"$OUT/main-sources.txt"
jar --create --file "$OUT/vcrelay.jar" --main-class vcrelay.relay.Main -C "$OUT/classes/main" .
echo "built $OUT/vcrelay.jar"

SEP=":"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=";" ;; esac

case "${1:-}" in
  test)
    { find codec/src/test/java relay/src/test/java shim/src/test/java -name '*.java'
      find shim/src/main/java/vcrelay/shim -maxdepth 1 -name '*.java'; } > "$OUT/test-sources.txt"
    javac "${JAVAC_FLAGS[@]}" -cp "$OUT/classes/main" -d "$OUT/classes/test" @"$OUT/test-sources.txt"
    java -cp "$OUT/classes/main${SEP}$OUT/classes/test" vcrelay.testkit.TestRunner \
      vcrelay.codec.CodecTests vcrelay.relay.RelayTests vcrelay.relay.RelaySecurityTests vcrelay.relay.PresenceTests vcrelay.shim.ShimTests vcrelay.shim.HostileRelayTests vcrelay.shim.E2eTests
    ;;
  diff)
    if [ $# -lt 3 ]; then
      echo "usage: ./build.sh diff <voicechat-bukkit.jar> <netty jar>..." >&2
      exit 2
    fi
    find tools/svc-diff/src/main/java -name '*.java' > "$OUT/diff-sources.txt"
    javac "${JAVAC_FLAGS[@]}" -cp "$OUT/classes/main" -d "$OUT/classes/diff" @"$OUT/diff-sources.txt"
    java -cp "$OUT/classes/main${SEP}$OUT/classes/diff" vcrelay.svcdiff.SvcDiff "${@:2}"
    ;;
  "") ;;
  *) echo "unknown target: $1" >&2; exit 2 ;;
esac
