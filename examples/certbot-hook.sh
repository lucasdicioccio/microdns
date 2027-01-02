#!/bin/sh
# Hooks for certbot's manual plugin, for a domain that delegates its
# _acme-challenge name to a microdns challenge zone:
#
#   certbot certonly --manual --preferred-challenges dns \
#     --manual-auth-hook    '/usr/local/bin/certbot-hook.sh add' \
#     --manual-cleanup-hook '/usr/local/bin/certbot-hook.sh remove' \
#     -d example.org -d '*.example.org'
#
# There is one file per domain in $MICRODNS_TENANTS (default:
# /etc/microdns-tenants), named after it without "*.", readable by root only,
# with what enrolling answered:
#
#   url=https://ns1.example.com:3333
#   leaf=...
#   apex=challenges.example.com.
#   token=...
set -eu

. "${MICRODNS_TENANTS:-/etc/microdns-tenants}/$CERTBOT_DOMAIN"

target="$url/register/txt/$leaf/$CERTBOT_VALIDATION?apex=$apex"
case "$1" in
    # append: a domain and its wildcard need two values at the same name
    add) method=POST target="$target&mode=append" ;;
    remove) method=DELETE ;;
    *) echo "usage: $0 add|remove" >&2; exit 2 ;;
esac

# the token goes through stdin: a command line shows in the list of processes
printf 'header = "Authorization: Bearer %s"\n' "$token" |
    curl --config - --fail --silent --show-error --max-time 30 --output /dev/null \
        --request "$method" "$target"
