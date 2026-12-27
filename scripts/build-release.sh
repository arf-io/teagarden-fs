#!/usr/bin/env bash
# Build the exact, intentionally small TeaGarden 1.0 platform matrix.
#
# Supported binary archives:
#   x86_64-unknown-linux-gnu  the default features
#   aarch64-apple-darwin      the default features (the NFS and S3 gateways run on
#                             Linux only and leave themselves out elsewhere)
#
# Each target must be built on a matching native host because this script runs
# the resulting binary to generate the man page and shell completions that ship
# beside it. Windows is not a TeaGarden 1.0 product target.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
repo="$PWD"
version="${1:-$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -1)}"
source_ref="${SOURCE_REF:-HEAD}"
out="${OUT:-dist}"
default_targets=(x86_64-unknown-linux-gnu)
read -r -a targets <<< "${TARGETS:-${default_targets[*]}}"

# A developer shell may have the QNX SDK prepended to PATH/LD_LIBRARY_PATH.
# Native release builds must not accidentally select qcc or load QNX host
# libraries. Remove only QNX SDK entries and also pin the Linux C/Rust linker
# below; preserve every unrelated caller path entry.
strip_qnx_entries() {
    local input="$1" result="" entry
    local -a entries
    IFS=: read -r -a entries <<< "$input"
    for entry in "${entries[@]}"; do
        [ -n "$entry" ] || continue
        case "$entry" in
            *[qQ][nN][xX]*) continue ;;
        esac
        [ -z "$result" ] || result+=:
        result+="$entry"
    done
    printf '%s' "$result"
}
release_path="$(strip_qnx_entries "$PATH")"
release_ld_library_path="$(strip_qnx_entries "${LD_LIBRARY_PATH:-}")"
release_pkg_config_path="$(strip_qnx_entries "${PKG_CONFIG_PATH:-}")"
[ -n "$release_path" ] || { echo "FATAL: sanitized release PATH is empty" >&2; exit 1; }
export PATH="$release_path"
if [ -n "$release_ld_library_path" ]; then
    export LD_LIBRARY_PATH="$release_ld_library_path"
else
    unset LD_LIBRARY_PATH
fi
if [ -n "$release_pkg_config_path" ]; then
    export PKG_CONFIG_PATH="$release_pkg_config_path"
else
    unset PKG_CONFIG_PATH
fi
# Release provenance describes one controlled native build, so external
# compiler selectors and flags are not inputs. This also removes less-obvious
# QNX settings such as `-Vgcc_ntox86_64`, which do not contain the word QNX.
unset QNX_HOST QNX_TARGET QNX_CONFIGURATION QCONF_OVERRIDE
unset MAKEFLAGS MFLAGS CC CXX AR AS LD NM OBJCOPY OBJDUMP RANLIB READELF SIZE STRIP
unset CFLAGS CPPFLAGS CXXFLAGS LDFLAGS CARGO_ENCODED_RUSTFLAGS
unset LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH
unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER
unset CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER
export RUSTFLAGS='-D warnings'

[ -n "$version" ] || { echo "FATAL: could not read workspace version" >&2; exit 1; }
[ "${#targets[@]}" -gt 0 ] || { echo "FATAL: at least one target is required" >&2; exit 1; }
git rev-parse --verify --quiet "${source_ref}^{commit}" >/dev/null || {
    echo "FATAL: SOURCE_REF '$source_ref' does not resolve to a commit" >&2
    exit 1
}
# The binary prints the bare version number, which stands for one commit only.
released="$(git rev-parse --verify --quiet "refs/tags/v${version}^{commit}" || true)"
[ -z "$released" ] || [ "$released" = "$(git rev-parse "${source_ref}^{commit}")" ] || {
    echo "FATAL: v$version is already released from another commit ($released)." >&2
    echo "       Raise the version, or build that release with SOURCE_REF=v$version." >&2
    exit 1
}

for tool in cargo file git gzip tar; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "FATAL: required release tool '$tool' is unavailable" >&2
        exit 1
    }
done
rustc_version="$(rustc --version)"
cargo_version="$(cargo --version)"
case "$rustc_version" in rustc\ 1.98.0\ *) ;; *)
    echo "FATAL: release builds require rustc 1.98.0, found: $rustc_version" >&2
    exit 1 ;;
esac
case "$cargo_version" in cargo\ 1.98.0\ *) ;; *)
    echo "FATAL: release builds require cargo 1.98.0, found: $cargo_version" >&2
    exit 1 ;;
esac
tar_version="$(tar --version 2>/dev/null | head -1 || true)"
if [[ "$tar_version" == *"GNU tar"* ]]; then
    archive_tar=tar
elif command -v gtar >/dev/null 2>&1 \
    && [[ "$(gtar --version 2>/dev/null | head -1 || true)" == *"GNU tar"* ]]; then
    archive_tar=gtar
else
    echo "FATAL: GNU tar is required for normalized release archives (install gtar on macOS)" >&2
    exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
    checksum_tool=sha256sum
elif command -v shasum >/dev/null 2>&1; then
    checksum_tool=shasum
else
    echo "FATAL: sha256sum or shasum is required" >&2
    exit 1
fi

install_file() {
    local mode="$1" source="$2" destination="$3"
    mkdir -p "$(dirname "$destination")"
    install -m "$mode" "$source" "$destination"
}

out="$(mkdir -p "$out" && cd "$out" && pwd)"
source_dir="$(mktemp -d)"
stage_dir="$(mktemp -d)"
trap 'rm -rf "$source_dir" "$stage_dir"' EXIT
git archive "$source_ref" | tar -x -C "$source_dir"

source_version="$(sed -nE 's/^version = "([^"]+)"/\1/p' "$source_dir/Cargo.toml" | head -1)"
[ "$source_version" = "$version" ] || {
    echo "FATAL: requested v$version but $source_ref contains v$source_version" >&2
    exit 1
}

host="$(rustc -vV | sed -n 's/^host: //p')"
commit="$(git rev-parse "${source_ref}^{commit}")"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo/target}"
case "$CARGO_TARGET_DIR" in
    /*) ;;
    *) CARGO_TARGET_DIR="$repo/$CARGO_TARGET_DIR" ;;
esac
mkdir -p "$CARGO_TARGET_DIR"
SOURCE_DATE_EPOCH="$(git show -s --format=%ct "$commit")"
export SOURCE_DATE_EPOCH

printf 'teagarden v%s\nsource commit: %s\nhost: %s\n' "$version" "$commit" "$host"

for target in "${targets[@]}"; do
    case "$target" in
        x86_64-unknown-linux-gnu)
            [ "$host" = "$target" ] || {
                echo "FATAL: $target must be built on a native $target host, not $host" >&2
                exit 1
            }
            archive_label="x86_64-linux-gnu"
            native_env=(
                CC=/usr/bin/gcc CXX=/usr/bin/g++ AR=/usr/bin/ar RANLIB=/usr/bin/ranlib
                CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc
            )
            expected_file='ELF 64-bit.*x86-64.*dynamically linked'
            linux_integration=1
            ;;
        aarch64-apple-darwin)
            [ "$host" = "$target" ] || {
                echo "FATAL: $target must be built on a native $target host, not $host" >&2
                exit 1
            }
            archive_label="arm64-macos"
            native_env=()
            expected_file='Mach-O 64-bit.*arm64'
            linux_integration=0
            ;;
        *)
            echo "FATAL: $target is not in the teagarden 1.0 binary support matrix" >&2
            exit 1
            ;;
    esac

    archive="$out/teagarden-v${version}-${archive_label}.tar.gz"
    checksum="${archive}.sha256"
    [ ! -e "$archive" ] && [ ! -e "$checksum" ] || {
        echo "FATAL: refusing to overwrite an existing release archive/checksum" >&2
        exit 1
    }
    find "$stage_dir" -mindepth 1 -depth -delete

    (
        cd "$source_dir"
        # The export has no Git, and a release has the bare version number.
        env -u CC -u CXX -u AR -u LD -u RANLIB -u STRIP \
            TEAGARDEN_RELEASE=1 \
            "${native_env[@]}" \
            cargo build --release --locked -p teagarden-cli --target "$target"
    )

    binary="$CARGO_TARGET_DIR/$target/release/teagarden"
    [ -x "$binary" ] || { echo "FATAL: build did not produce $binary" >&2; exit 1; }
    linkage="$(file -b "$binary")"
    printf '%s\n' "$linkage" | grep -Eqi "$expected_file" || {
        echo "FATAL: unexpected $target binary: $linkage" >&2
        exit 1
    }
    "$binary" --version | grep -Fx "teagarden $version" >/dev/null || {
        echo "FATAL: built binary does not report teagarden $version" >&2
        exit 1
    }

    install_file 0755 "$binary" "$stage_dir/teagarden"
    install_file 0644 "$source_dir/LICENSE" "$stage_dir/LICENSE"
    install_file 0644 "$source_dir/README.md" "$stage_dir/README.md"
    printf '%s\n' \
        'schema=https://teagarden.arf.io/release-build-info/v1' \
        "version=$version" \
        "source_commit=$commit" \
        "target=$target" \
        "features=full" \
        "rustc=$rustc_version" \
        "cargo=$cargo_version" \
        "source_date_epoch=$SOURCE_DATE_EPOCH" \
        > "$stage_dir/BUILD-INFO.txt"
    archive_paths=(teagarden LICENSE README.md BUILD-INFO.txt share/man
        share/bash-completion share/zsh share/fish)
    if [ "$linux_integration" -eq 1 ]; then
        install_file 0755 "$source_dir/scripts/mount.teagarden" \
            "$stage_dir/libexec/teagarden/mount.teagarden"
        install_file 0755 "$source_dir/scripts/umount.fuse.teagarden" \
            "$stage_dir/libexec/teagarden/umount.fuse.teagarden"
        install_file 0755 "$source_dir/scripts/teagarden-dev-attach" \
            "$stage_dir/libexec/teagarden/teagarden-dev-attach"
        install_file 0644 "$source_dir/system/teagarden-dev@.service" \
            "$stage_dir/system/teagarden-dev@.service"
        archive_paths+=(libexec system)
    fi
    mkdir -p \
        "$stage_dir/share/man/man1" \
        "$stage_dir/share/bash-completion/completions" \
        "$stage_dir/share/zsh/site-functions" \
        "$stage_dir/share/fish/vendor_completions.d"
    "$binary" man > "$stage_dir/share/man/man1/teagarden.1"
    "$binary" completions bash > "$stage_dir/share/bash-completion/completions/teagarden"
    "$binary" completions zsh > "$stage_dir/share/zsh/site-functions/_teagarden"
    "$binary" completions fish > "$stage_dir/share/fish/vendor_completions.d/teagarden.fish"

    "$source_dir/scripts/release/verify-no-dotfiles.sh" "$stage_dir"
    find "$stage_dir" -type d -exec chmod 0755 {} +
    (
        cd "$stage_dir"
        "$archive_tar" --sort=name --format=ustar --mtime="@${SOURCE_DATE_EPOCH}" \
            --owner=0 --group=0 --numeric-owner --no-xattrs --no-acls --no-selinux \
            -cf - "${archive_paths[@]}" | gzip -n > "$archive"
    )
    "$source_dir/scripts/release/verify-no-dotfiles.sh" "$archive"
    (
        cd "$out"
        if [ "$checksum_tool" = sha256sum ]; then
            sha256sum "$(basename "$archive")" > "$(basename "$checksum")"
            sha256sum -c "$(basename "$checksum")"
        else
            shasum -a 256 "$(basename "$archive")" > "$(basename "$checksum")"
            shasum -a 256 -c "$(basename "$checksum")"
        fi
    )
    printf 'built %s (%s)\n' "$archive" "$linkage"
done

printf 'release artifacts:\n'
ls -l "$out"/teagarden-v"$version"-*.tar.gz "$out"/teagarden-v"$version"-*.tar.gz.sha256
