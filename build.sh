#!/usr/bin/env bash
# Builds jwt-forge.jar. No Gradle or Maven: the Montoya API is the only dependency
# and Burp supplies its implementation at runtime.
set -euo pipefail
cd "$(dirname "$0")"

API_VERSION=2026.7
API_JAR="lib/montoya-api-${API_VERSION}.jar"
OUT=jwt-forge.jar

if [ ! -f "$API_JAR" ]; then
  echo "fetching montoya-api ${API_VERSION}"
  mkdir -p lib
  curl -fsSL -o "$API_JAR" \
    "https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${API_VERSION}/montoya-api-${API_VERSION}.jar"
fi

rm -rf build "$OUT"
mkdir -p build
find src -name '*.java' > build/sources.txt
javac --release 17 -Xlint:all,-serial -cp "$API_JAR" -d build @build/sources.txt
jar --create --file "$OUT" -C build forge
echo "built $(pwd)/$OUT"
