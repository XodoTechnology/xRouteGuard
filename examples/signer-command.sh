#!/usr/bin/env bash
# xRouteGuard external signer helper — reference implementation.
#
# Protocol (see [signer] in xrouteguard.example.toml):
#   signer-command.sh keygen <key_ref>   -> SPKI DER public key on stdout
#   signer-command.sh sign   <key_ref>   -> RSA PKCS#1 v1.5 + SHA-256 sig
#                                           (data on stdin, sig on stdout)
#   signer-command.sh delete <key_ref>   -> best-effort removal
#   signer-command.sh pubkey <key_ref>   -> SPKI DER (internal use)
#
# This reference stores keys as PEM files under $XR_SIGNER_KEYDIR.
# Replace the keygen/sign/delete bodies with pkcs11-tool, yubihsm-shell,
# `aws kms`/`gcloud kms` calls, etc. for real HSM/KMS backends.
set -euo pipefail

KEYDIR="${XR_SIGNER_KEYDIR:-./signer-keys}"
mkdir -p "$KEYDIR"

key_path() { echo "$KEYDIR/$1.pem"; }

cmd="${1:-}"
ref="${2:-}"
if [ -z "$cmd" ] || [ -z "$ref" ]; then
  echo "usage: $0 {keygen|sign|delete|pubkey} <key_ref>" >&2
  exit 2
fi

# Sanitize the ref: it becomes a filename.
case "$ref" in
  *[!A-Za-z0-9._-]*) echo "bad key_ref" >&2; exit 2 ;;
esac

case "$cmd" in
  keygen)
    # Generate RSA-2048, store PEM privately (0600), emit SPKI DER.
    pem="$(key_path "$ref")"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
      -out "$pem" 2>/dev/null
    chmod 600 "$pem"
    openssl pkey -in "$pem" -pubout -outform DER
    ;;
  sign)
    pem="$(key_path "$ref")"
    [ -f "$pem" ] || { echo "unknown key_ref $ref" >&2; exit 1; }
    # dgst hashes stdin with SHA-256 then applies RSA PKCS#1 v1.5 —
    # identical to aws-lc's RSA_PKCS1_SHA256 used by the db backend.
    openssl dgst -sha256 -sign "$pem"
    ;;
  pubkey)
    pem="$(key_path "$ref")"
    openssl pkey -in "$pem" -pubout -outform DER
    ;;
  delete)
    rm -f "$(key_path "$ref")"
    ;;
  *)
    echo "unknown command: $cmd" >&2
    exit 2
    ;;
esac
