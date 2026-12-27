# shellcheck shell=bash
# Sourced by the scripts that format a block device over NBD.
#
# They run mkfs and `nbd-client -d` as administrator. Both destroy or cut off what they
# are pointed at, so: only a whole /dev/nbdN that nobody uses is taken, and only a device
# that this script attached itself is ever disconnected.
#
# NBD_DEV names the device.
NBD_ATTACHED=""

is_block_device() { [ -b "$1" ]; }

# Fails, and says why, unless $NBD_DEV is an NBD device that nobody uses.
nbd_check_free() {
  case "${NBD_DEV#/dev/nbd}" in
    "$NBD_DEV" | "" | *[!0-9]*)
      echo "NBD_DEV is '$NBD_DEV'. Only a whole NBD device such as /dev/nbd0 is formatted here." >&2
      return 1 ;;
  esac
  if ! is_block_device "$NBD_DEV"; then
    echo "$NBD_DEV is not a block device (is the nbd module loaded?)" >&2
    return 1
  fi
  if sudo nbd-client -c "$NBD_DEV" >/dev/null 2>&1; then
    echo "$NBD_DEV is in use. Name a free one with NBD_DEV=" >&2
    return 1
  fi
}

# Attach $NBD_DEV to the server on port $1 of this computer.
nbd_attach() {
  nbd_check_free || return 1
  if ! sudo nbd-client -b 4096 -N "" 127.0.0.1 "$1" "$NBD_DEV" >/dev/null 2>&1; then
    echo "nbd-client could not attach $NBD_DEV" >&2
    return 1
  fi
  NBD_ATTACHED="$NBD_DEV"
}

# Disconnect the device that nbd_attach attached. Without one, does nothing.
nbd_detach() {
  [ -n "$NBD_ATTACHED" ] || return 0
  # Bounded where the system can: a server that hangs must not hold up the clean-up.
  if command -v timeout >/dev/null 2>&1; then
    timeout 15 sudo nbd-client -d "$NBD_ATTACHED" >/dev/null 2>&1
  else
    sudo nbd-client -d "$NBD_ATTACHED" >/dev/null 2>&1
  fi || true
  NBD_ATTACHED=""
}
