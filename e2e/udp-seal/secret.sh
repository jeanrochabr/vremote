#!/bin/bash
# The repository and its logs are public, so the server address, its keys and the password reach
# a runner encrypted to a key it made.
#   secret.sh keygen <dir>          make <dir>/priv.pem and <dir>/pub.pem
#   secret.sh wait <dir> <name>     wait for secret-<run>-<name>.b64 on the branch, decrypt to <dir>/secret.txt
set -euo pipefail
OPENSSL=openssl
[ -x /opt/homebrew/opt/openssl@3/bin/openssl ] && OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl
OAEP=(-pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256)
case $1 in
keygen)
  mkdir -p "$2"
  $OPENSSL genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$2/priv.pem" 2>/dev/null
  $OPENSSL pkey -in "$2/priv.pem" -pubout -out "$2/pub.pem"
  ;;
wait)
  d=$2
  path="e2e/udp-seal/secret-${GITHUB_RUN_ID}-$3.b64"
  for _ in $(seq 1080); do
    if gh api "repos/$GITHUB_REPOSITORY/contents/$path?ref=$GITHUB_REF_NAME" --jq .content \
        > "$d/content.b64" 2>/dev/null && test -s "$d/content.b64"; then
      break
    fi
    sleep 10
  done
  test -s "$d/content.b64"
  $OPENSSL base64 -d -in "$d/content.b64" -out "$d/secret.b64"
  $OPENSSL base64 -d -A -in "$d/secret.b64" -out "$d/secret.bin"
  $OPENSSL pkeyutl -decrypt -inkey "$d/priv.pem" "${OAEP[@]}" -in "$d/secret.bin" -out "$d/secret.txt"
  test "$(wc -l < "$d/secret.txt" | tr -d ' ')" -ge 4
  ;;
*)
  echo "usage: $0 keygen|wait ..." >&2
  exit 2
  ;;
esac
