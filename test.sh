#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
./build.sh >/dev/null
mkdir -p build-test
javac --release 17 -nowarn -cp "build:lib/montoya-api-2026.7.jar" -d build-test test/forge/*.java
java -cp "build:build-test:lib/montoya-api-2026.7.jar" forge.SelfTest
