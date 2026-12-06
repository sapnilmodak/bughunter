#!/bin/sh
# Builds the APK fixtures with the real Android resource compiler and signer,
# using Debian packages only. Run inside a throwaway container:
#
#   docker run --rm -v "$PWD:/fixtures" debian:bookworm sh /fixtures/build.sh
#
# The signing keys are generated on the fly and discarded. The fixtures carry no
# classes.dex; DEX behaviour is covered by tests/android_intel/dex_builder.py.
set -eu
apt-get update -qq
apt-get install -y -qq aapt android-framework-res apksigner default-jdk-headless >/dev/null

HERE=$(cd "$(dirname "$0")" && pwd)
FRAMEWORK=/usr/share/android-framework-res/framework-res.apk
WORK=$(mktemp -d)

keytool -genkeypair -keystore "$WORK/debug.jks" -storepass android -keypass android -alias key \
  -dname "CN=Android Debug, O=Android, C=US" -keyalg RSA -keysize 2048 -validity 3650 >/dev/null 2>&1
keytool -genkeypair -keystore "$WORK/release.jks" -storepass android -keypass android -alias key \
  -dname "CN=Fixture Release, O=Example" -keyalg RSA -keysize 2048 -validity 3650 >/dev/null 2>&1

build() {
  name=$1
  keystore=$2
  src="$HERE/src/$name"
  out="$WORK/$name"
  mkdir -p "$out"
  if [ -d "$src/res" ]; then
    aapt2 compile --dir "$src/res" -o "$out/res.zip"
    aapt2 link -I "$FRAMEWORK" --manifest "$src/AndroidManifest.xml" -o "$out/app.apk" "$out/res.zip"
  else
    aapt2 link -I "$FRAMEWORK" --manifest "$src/AndroidManifest.xml" -o "$out/app.apk"
  fi
  apksigner sign --ks "$WORK/$keystore.jks" --ks-pass pass:android --key-pass pass:android \
    --min-sdk-version 16 --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
    --out "$HERE/$name.apk" "$out/app.apk"
  rm -f "$HERE/$name.apk.idsig"
  echo "built $name.apk"
}

build insecure debug
build secure release
build legacy release
aapt2 dump xmltree --file AndroidManifest.xml "$HERE/insecure.apk" > "$HERE/insecure.xmltree.txt"
aapt2 version 2>&1
