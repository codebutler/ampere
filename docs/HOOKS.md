# Custom hooks on plug/unplug events

Ampere is sandboxed, so it can't shell out to `~/bin/on-plug.sh` directly. But it writes every plug/unplug event to the activity log, and an unsandboxed user LaunchAgent can watch that log and react.

## Pattern

1. Ampere appends events to `~/Library/Containers/com.codebutler.Ampere/Data/Library/Application Support/Ampere/activity.log`.
2. You install a LaunchAgent that watches that file (or polls every N seconds) and runs whatever script you want when new lines appear.
3. The LaunchAgent runs as your user, unsandboxed — full filesystem access, can call shortcuts, hit network, anything.

## Template

`~/Library/LaunchAgents/com.example.ampere-hooks.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.example.ampere-hooks</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/zsh</string>
        <string>-c</string>
        <string>exec ~/bin/ampere-hooks.sh</string>
    </array>
    <key>WatchPaths</key>
    <array>
        <string>~/Library/Containers/com.codebutler.Ampere/Data/Library/Application Support/Ampere/activity.log</string>
    </array>
    <key>RunAtLoad</key><false/>
</dict>
</plist>
```

Load it: `launchctl load ~/Library/LaunchAgents/com.example.ampere-hooks.plist`

`~/bin/ampere-hooks.sh`:

```bash
#!/usr/bin/env zsh
set -eu
LOG="$HOME/Library/Containers/com.codebutler.Ampere/Data/Library/Application Support/Ampere/activity.log"
TAIL_STATE="$HOME/.ampere-hooks.lastline"

last_seen=$(cat "$TAIL_STATE" 2>/dev/null || echo 0)
current_lines=$(wc -l < "$LOG")
new_lines=$((current_lines - last_seen))
echo "$current_lines" > "$TAIL_STATE"

if (( new_lines > 0 )); then
    tail -n "$new_lines" "$LOG" | while read -r line; do
        case "$line" in
            *"plug watts="*)
                osascript -e 'display notification "Charger plugged in" with title "Ampere"'
                ;;
            *"unplug "*)
                osascript -e 'display notification "Charger unplugged" with title "Ampere"'
                # Or: shortcuts run "Set Focus to Do Not Disturb"
                ;;
        esac
    done
fi
```

## Why this pattern

- **Ampere stays sandboxed** — no NSTask, no broad filesystem entitlements, ships to the App Store if you ever want.
- **Hook script runs unsandboxed** — your LaunchAgent inherits your full user environment.
- **No coordination needed** — the activity log is already there for diagnostics; hooks just piggyback.
- **Reversible** — `launchctl unload <plist>` and the hooks stop. Removing Ampere's app container removes the log file too.

## Log format

Each line:

```
<ISO8601-timestamp>  <event> <key=value>…
```

Currently emitted events:

| Event | Fields | When |
|---|---|---|
| `plug` | `watts`, `tier`, `family`, `battery` | Adapter connected |
| `unplug` | `watts`, `tier`, `family`, `battery` | Adapter disconnected |

(Trivial to add more — open an issue / PR.)
