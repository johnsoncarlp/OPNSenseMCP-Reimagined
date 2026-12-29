// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

export const RELOAD_COMMAND = '/usr/local/etc/rc.reload_all';

/**
 * Runs rc.reload_all and returns when all services are started, with its output.
 *
 * The command itself does not end when Kea is on: it waits for the output of the
 * services it starts last, and Kea keeps that open for as long as it runs. Ending
 * the command ends Kea too. So it runs on its own (daemon), and this script waits
 * until it has started the services; what is left of it ends when Kea next stops.
 * It removes the directory itself in case this script is gone by then.
 * Kept free of dollar-brace and backticks so it can live in a String.raw template.
 */
export const RELOAD_SCRIPT = String.raw`d=$(mktemp -d /tmp/mcp-reload.XXXXXX) || exit 1
cat > "$d/run" <<'EOF'
/usr/local/etc/rc.reload_all > "$1/out" 2>&1
echo $? > "$1/code"
sleep 60
rm -rf "$1"
EOF
/usr/sbin/daemon -f /bin/sh "$d/run" "$d" || { rm -r "$d"; exit 1; }
seen=
gone=0
while [ ! -s "$d/code" ]; do
  starting=
  running=$(pgrep -f "^/bin/sh $d/run ")
  if [ -n "$running" ]; then gone=0; else gone=$((gone + 1)); fi
  if [ "$gone" -ge 10 ] && [ ! -s "$d/code" ]; then
    cat "$d/out"
    rm -r "$d"
    echo "The reload was stopped before it ended." >&2
    exit 1
  fi
  for p in $running; do
    for php in $(pgrep -P "$p"); do ps -o command= -p "$(pgrep -P "$php" | paste -sd, -)" 2>/dev/null | grep -q "rc.freebsd'* '*start" && starting=1; done
  done
  [ -n "$starting" ] && seen=1
  [ -n "$seen" ] && [ -z "$starting" ] && break
  sleep 0.3
done
cat "$d/out"
code=$(cat "$d/code" 2>/dev/null || echo 0)
rm -rf "$d"
exit "$code"
`;
