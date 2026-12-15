#!/usr/bin/env sh
set -efu

script_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
. "$script_dir/feature-policy.sh"

if [ "$#" -ne 1 ]; then
    echo 'usage: validate-features.sh default|FEATURES (defaults disabled unless selected)' >&2
    exit 2
fi

# Cargo accepts comma- or whitespace-separated root names. Split words only
# with pathname expansion disabled. Never interpret feature input as shell code.
selection=$(printf '%s' "$1" | tr ',' ' ')
set -- $selection
if [ "$#" -eq 0 ]; then
    echo 'select at least one Fluxheim feature or default' >&2
    exit 2
fi
features=""
for requested do
    # Check direct eligibility even when a previous alias implies this name.
    if ! expanded=$(expand_fluxheim_feature "$requested"); then
        echo "unknown or internal Fluxheim package feature" >&2
        exit 2
    fi
    case ",$features," in
        *",$requested,"*) continue ;;
        *) features="${features:+$features,}$expanded" ;;
    esac
done

TLS_BACKENDS="tls-rustls tls-rustls-fips tls-openssl"
PHP_RUNTIMES="php-fpm"
PRIVACY_INCOMPATIBLE_FEATURES="cache geoip metrics-otlp metrics otel-otlp otel-tracing compression wasm"
tls_count=0
tls_selected=""
php_count=0
php_selected=""

contains_feature() {
    feature="$1"
    case ",$features," in
        *",$feature,"*) return 0 ;;
        *) return 1 ;;
    esac
}

for backend in $TLS_BACKENDS; do
    if contains_feature "$backend"; then
        tls_count=$((tls_count + 1))
        if [ -n "$tls_selected" ]; then
            tls_selected="$tls_selected,$backend"
        else
            tls_selected="$backend"
        fi
    fi
done

if [ "$tls_count" -gt 1 ]; then
    echo "select only one Fluxheim TLS backend feature: tls-rustls, tls-rustls-fips, or tls-openssl; selected $tls_selected" >&2
    exit 1
fi

for runtime in $PHP_RUNTIMES; do
    if contains_feature "$runtime"; then
        php_count=$((php_count + 1))
        if [ -n "$php_selected" ]; then
            php_selected="$php_selected,$runtime"
        else
            php_selected="$runtime"
        fi
    fi
done

if [ "$php_count" -gt 1 ]; then
    echo "select only one Fluxheim PHP runtime feature; selected $php_selected" >&2
    exit 1
fi

if contains_feature privacy-mode; then
    for incompatible in $PRIVACY_INCOMPATIBLE_FEATURES; do
        if contains_feature "$incompatible"; then
            case "$incompatible" in
                metrics)
                    echo "privacy-mode cannot be combined with metrics; zero-retention builds must not compile request metrics" >&2
                    ;;
                cache)
                    echo "privacy-mode cannot be combined with the cache feature" >&2
                    ;;
                *)
                    echo "privacy-mode cannot be combined with $incompatible" >&2
                    ;;
            esac
            exit 1
        fi
    done
fi
