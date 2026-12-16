#!/bin/bash
# Make the CI container look like an ordinary machine before building:
#
# - a machine id: the key-slot hardware binding reads /etc/machine-id, and a
#   bare container image has none, so `vault::tests::two_factor_roundtrip`
#   could not bind to anything;
# - an unprivileged user, `builder`, to build and test as. The jobs run as
#   root in the container, and root ignores file permissions, so the tests
#   that prove a refusal on an unreadable database or an unwritable volume
#   directory cannot pass as root. GitHub's runners already build as an
#   ordinary user.
#
# Run as root, once per job, after the checkout. Later steps run cargo with
# `runuser -u builder --`.
set -eu

if [ ! -s /etc/machine-id ]; then
  tr -d '-' < /proc/sys/kernel/random/uuid > /etc/machine-id
fi

id builder >/dev/null 2>&1 || useradd --create-home --shell /bin/bash builder
chown -R builder: "$GITHUB_WORKSPACE"
echo "/home/builder/.cargo/bin" >> "$GITHUB_PATH"
