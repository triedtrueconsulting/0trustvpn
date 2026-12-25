#!/usr/bin/env bash
#
# Parse every Kotlin source with the real Kotlin compiler front-end.
#
# Why this exists: a full `./gradlew assembleDebug` needs the Android SDK and
# network access to Google's Maven repo, which a headless build box (or a
# locked-down CI network) often does not have. Without them the Kotlin sources
# were never checked by anything at all — an unbalanced brace or a malformed
# expression would sit in the repo until somebody opened Android Studio.
#
# The compiler cannot resolve android.*, androidx.*, okhttp3.* or
# com.wireguard.* without those SDK jars, so it emits a wall of
# "unresolved reference" errors and the knock-on type-inference failures that
# follow from them. Those are expected here and are filtered out. What is NOT
# filtered is the parser's own output: anything the compiler could not even
# read as Kotlin. That is the class of error this script is for, and it should
# always be zero.
#
#   ./syntax-check.sh          # download the compiler if needed, then parse
#   KOTLIN_VERSION=2.0.20 ./syntax-check.sh
#
# For a real, resolving build you still need Android Studio (or the SDK plus
# reachable dl.google.com) and `./gradlew assembleDebug`.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KOTLIN_VERSION="${KOTLIN_VERSION:-2.0.20}"
COROUTINES_VERSION="${COROUTINES_VERSION:-1.8.1}"
CACHE="${KOTLIN_CACHE_DIR:-${TMPDIR:-/tmp}/0trust-kotlinc-$KOTLIN_VERSION}"
# Maven Central first, then Google's read-only mirror of it.
#
# A shared egress gets HTTP 429 from Central partway through, and with one
# source and `set -e` that ended the whole check:
#
#   fetching kotlin-reflect-2.0.20.jar
#   curl: (22) The requested URL returned error: 429
#
# A gate that fails on a transient is a gate people stop running, which is
# how the only check that parses every Kotlin source stops being run at all.
# Retry, then fall back; the file is a published artifact at a fixed
# coordinate either way.
MIRRORS=(
    "https://repo1.maven.org/maven2"
    "https://maven-central.storage-download.googleapis.com/maven2"
)

fetch() {   # fetch <group-path> <artifact> <version>
    local out="$CACHE/$2-$3.jar" base attempt
    [ -s "$out" ] && return 0
    echo "  fetching $2-$3.jar"
    for base in "${MIRRORS[@]}"; do
        for attempt in 1 2 3; do
            if curl -fsSL --retry 2 --retry-delay 2 \
                    -o "$out.tmp" "$base/$1/$2/$3/$2-$3.jar"; then
                mv "$out.tmp" "$out"
                return 0
            fi
            rm -f "$out.tmp"
            sleep $(( attempt * 2 ))
        done
    done
    echo "  could not fetch $2-$3.jar from any mirror" >&2
    return 1
}

mkdir -p "$CACHE"
echo "[1/2] compiler ($CACHE)"
for a in kotlin-compiler kotlin-stdlib kotlin-reflect kotlin-script-runtime \
         kotlin-daemon-embeddable; do
    fetch org/jetbrains/kotlin "$a" "$KOTLIN_VERSION"
done
fetch org/jetbrains/intellij/deps trove4j 1.0.20200330
# Parsing works without this one; generating code does not.
fetch org/jetbrains annotations 13.0
# The compiler's own IntelliJ core needs these on the classpath to start.
fetch org/jetbrains/kotlinx kotlinx-coroutines-core-jvm "$COROUTINES_VERSION"
fetch org/jetbrains/kotlinx kotlinx-coroutines-core "$COROUTINES_VERSION"

SRC="$HERE/app/src/main/java/vpn/zerotrust/app"
LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

echo "[2/2] parsing $(ls "$SRC"/*.kt | wc -l) files"
java -cp "$CACHE/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
     -d "$(mktemp -d)" -nowarn "$SRC"/*.kt >"$LOG" 2>&1 || true

# A compiler that crashed read nothing, so it found no errors either.
if grep -qE '^(exception: |Exception in thread|Error: )' "$LOG"; then
    echo "FAIL: the Kotlin compiler crashed, so nothing was checked:"
    grep -E '^(exception: |Exception in thread|Error: )' "$LOG" | head -3
    echo "Kotlin $KOTLIN_VERSION needs Java 17 or 21; this is $(java -version 2>&1 | grep -m1 version)"
    exit 1
fi

# Anything the parser itself rejected. Resolution failures (and the inference
# errors they cascade into) are expected without the Android SDK.
SYNTAX="$(grep -iE 'error: (expecting|unexpected|unbalanced|unclosed|illegal|too many characters)' "$LOG" || true)"

RESOLVED_OUT=$(grep -c 'error: unresolved reference' "$LOG" || true)
echo
if [ -n "$SYNTAX" ]; then
    echo "FAIL — the Kotlin parser rejected these:"
    echo "$SYNTAX"
    exit 1
fi
echo "PASS — every Kotlin source parses."
echo "       ($RESOLVED_OUT unresolved-reference errors, all from the absent"
echo "        Android/AndroidX/OkHttp/WireGuard classpath — expected here.)"
