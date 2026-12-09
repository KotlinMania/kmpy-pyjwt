#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cli=${PYTHON_KOTLIN_ANTLR:-"$root/../python-kotlin-antlr/build/local-python-proof/python-kotlin-antlr.kexe"}
source_root="$root/tmp/pyjwt-2.15.1/jwt"
output_root="$root/src/common/commonMain/kotlin"
provenance_prefix="upstream-python: pyjwt v2.15.1 jwt/"
modules=(
    exceptions.py
    warnings.py
    types.py
    utils.py
    jwk_set_cache.py
    api_jwk.py
    algorithms.py
    api_jws.py
    api_jwt.py
)
module=
check=false
while (($#)); do
    case $1 in
        --check) check=true; shift ;;
        --module)
            if [[ -z ${2:-} ]]; then
                echo 'Usage: regenerate-python.sh [--check] [--module <Python module>]' >&2
                exit 2
            fi
            found=false
            for m in "${modules[@]}"; do
                if [[ $m == "$2" ]]; then found=true; break; fi
            done
            $found || { echo "Unknown pyjwt module: $2" >&2; exit 2; }
            module=$2; shift 2 ;;
        *) echo 'Usage: regenerate-python.sh [--check] [--module <Python module>]' >&2; exit 2 ;;
    esac
done
mkdir -p "$root/build"
scratch=$(mktemp -d "$root/build/regenerate-python.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
"$cli" plan-modules io.github.kotlinmania.pyjwt "${modules[@]}" > "$scratch/layout"
selected_outputs=()
while IFS=$'\t' read -r input package output kind; do
    [[ "$kind" == source ]] || { echo "Stub emission is not supported: $input" >&2; exit 2; }
    mkdir -p "$scratch/${output%/*}"
    if [[ -z $module || $module == "$input" ]]; then
        selected_outputs+=("$input"$'\t'"$output")
    fi
done < "$scratch/layout"
(("${#selected_outputs[@]}" > 0))
"$cli" translate-batch \
    --package-prefix io.github.kotlinmania.pyjwt \
    --source-root "$source_root" \
    --external-root "cryptography:io.github.kotlinmania.cryptography=$root/../kmpy-cryptography/tmp/cryptography-50.0.2/src/cryptography=$root/../kmpy-cryptography/src/common/commonMain/kotlin" \
    --bigint-symbol cryptography.hazmat.bindings._rust.asn1.decode_dss_signature \
    --bigint-symbol cryptography.hazmat.bindings._rust.asn1.encode_dss_signature \
    --bigint-symbol cryptography.hazmat.primitives.asymmetric.utils.decode_dss_signature \
    --bigint-symbol cryptography.hazmat.primitives.asymmetric.utils.encode_dss_signature \
    --bigint-symbol decode_dss_signature \
    --bigint-symbol encode_dss_signature \
    --bigint-symbol jwt.utils.bytes_to_number \
    --bigint-symbol jwt.utils.from_base64url_uint \
    --bigint-symbol jwt.utils.number_to_bytes.num \
    --bigint-symbol jwt.utils.to_base64url_uint.val \
    --bigint-symbol cryptography.hazmat.primitives.asymmetric.rsa.rsa_recover_prime_factors \
    --bigint-symbol cryptography.hazmat.primitives.asymmetric.rsa.rsa_crt_dmp1 \
    --bigint-symbol cryptography.hazmat.primitives.asymmetric.rsa.rsa_crt_dmq1 \
    --bigint-symbol cryptography.hazmat.primitives.asymmetric.rsa.rsa_crt_iqmp \
    --bigint-symbol rsa_recover_prime_factors \
    --bigint-symbol rsa_crt_dmp1 \
    --bigint-symbol rsa_crt_dmq1 \
    --bigint-symbol rsa_crt_iqmp \
    --bigint-symbol EllipticCurve.group_order \
    --bigint-symbol RSAPublicNumbers.e \
    --bigint-symbol RSAPublicNumbers.n \
    --bigint-symbol RSAPrivateNumbers.p \
    --bigint-symbol RSAPrivateNumbers.q \
    --bigint-symbol RSAPrivateNumbers.d \
    --bigint-symbol RSAPrivateNumbers.dmp1 \
    --bigint-symbol RSAPrivateNumbers.dmq1 \
    --bigint-symbol RSAPrivateNumbers.iqmp \
    --bigint-symbol EllipticCurvePublicNumbers.x \
    --bigint-symbol EllipticCurvePublicNumbers.y \
    --bigint-symbol EllipticCurvePrivateNumbers.private_value \
    --output-root "$scratch" \
    --provenance-prefix "$provenance_prefix" \
    "${modules[@]}"
for entry in "${selected_outputs[@]}"; do
    input=${entry%%$'\t'*}
    output=${entry#*$'\t'}
    dest="$output_root/$output"
    provenance="// $provenance_prefix$input"
    if [[ -e $dest || -L $dest ]]; then
        if [[ ! -f $dest || -L $dest ]] || [[ $(head -n 1 -- "$dest") != "$provenance" ]]; then
            echo "Refusing to replace a file without matching provenance: $dest" >&2
            exit 2
        fi
    fi
    if $check; then
        cmp "$scratch/$output" "$dest"
    else
        mkdir -p "$output_root/${output%/*}"
        mv -f -- "$scratch/$output" "$dest"
    fi
done
