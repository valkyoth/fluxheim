#!/bin/sh
# Install as a trusted executable. Arguments: private client option file,
# then one or more local ports authorized to receive that account.
set -eu
[ "$#" -ge 2 ] || exit 1
case "$1" in
    /*) options=$1 ;;
    *) exit 1 ;;
esac
shift
[ "${FLUXHEIM_HEALTH_BACKEND_HOST:-}" = 127.0.0.1 ] || exit 1
port=${FLUXHEIM_HEALTH_BACKEND_PORT:-}
case "$port" in
    ''|*[!0-9]*) exit 1 ;;
esac
for allowed in "$@"; do
    if [ "$allowed" = "$port" ]; then
        exec /usr/bin/mysql --defaults-file="$options" --protocol=TCP \
            --host=127.0.0.1 --port="$port" --connect-timeout=2 \
            --batch --skip-column-names --execute='SELECT 1'
    fi
done
exit 1
