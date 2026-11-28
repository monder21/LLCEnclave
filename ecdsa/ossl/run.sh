#!/bin/bash

BINARY="openssl"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --patched) BINARY="openssl_patched" ;;
    *) echo "Unknown argument: $1"; exit 1 ;;
  esac
  shift
done

mkdir -p /usr/local/ssl
printf "openssl_conf = openssl_init\n\n[openssl_init]\n" | tee /usr/local/ssl/openssl.cnf > /dev/null

exec chrt -f 99 /bin/sh -c "
  while true; do
    /bin/ecdsa/ossl/$BINARY dgst -ecdsa-with-SHA1 -sign /bin/ecdsa/ossl/private.pem /bin/ecdsa/ossl/data > /dev/null
  done
"