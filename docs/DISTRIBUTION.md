# Distributing Ampere

Practical playbook. Most of this needs your Apple Developer account, your signing keys, and your hosting — Ampere is built so the code is ready, but the setup actions are yours.

## 1. Code-sign + notarize

Required so users don't see "App is damaged" / Gatekeeper bounce on first launch.

### One-time setup

1. Join Apple Developer Program ($99/yr).
2. In Xcode → Settings → Accounts, add your Apple ID and download the **Developer ID Application** certificate (this is the cert for distributing outside the App Store).
3. In Xcode → Ampere target → Signing & Capabilities, set Team to your team. Switch from "Sign to Run Locally" to your Developer ID Application cert. Set the signing style to Manual or Automatic — your call.

### Each release build

```bash
# Archive a release build
xcodebuild -project Ampere.xcodeproj -scheme Ampere -configuration Release \
  -archivePath build/Ampere.xcarchive archive

# Export the .app
xcodebuild -exportArchive -archivePath build/Ampere.xcarchive \
  -exportPath build/export \
  -exportOptionsPlist docs/ExportOptions.plist
```

`docs/ExportOptions.plist` (you'll need to create this; example):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>method</key><string>developer-id</string>
    <key>signingStyle</key><string>automatic</string>
    <key>teamID</key><string>YOUR_TEAM_ID</string>
    <key>destination</key><string>export</string>
</dict>
</plist>
```

### Notarize

```bash
# Zip the .app
ditto -c -k --sequesterRsrc --keepParent build/export/Ampere.app build/export/Ampere.zip

# Submit (one-time: store credentials with `notarytool store-credentials`)
xcrun notarytool submit build/export/Ampere.zip \
  --keychain-profile "AmpereNotary" \
  --wait

# On success, staple
xcrun stapler staple build/export/Ampere.app
```

After stapling, ship the stapled .app.

### `notarytool` credentials setup

```bash
xcrun notarytool store-credentials "AmpereNotary" \
  --apple-id you@codebutler.com \
  --team-id YOUR_TEAM_ID \
  --password "<app-specific password from appleid.apple.com>"
```

## 2. Sparkle auto-update

Lets users get updates without manual re-download.

### Add the dependency

In Xcode → File → Add Package Dependencies → `https://github.com/sparkle-project/Sparkle` (use the latest stable major version).

Add Sparkle to the Ampere target's Frameworks.

### Generate EdDSA signing keys

```bash
# One-time, run inside the Sparkle build directory or via brew install sparkle:
# brew install --cask sparkle  (gets you generate_keys, sign_update)
./bin/generate_keys
# Writes a public key to stdout. Save it.
# Private key lives in the Keychain — back it up!
```

Add the public key to your app's Info.plist:

```
INFOPLIST_KEY_SUPublicEDKey = "<the public key from generate_keys>"
INFOPLIST_KEY_SUFeedURL = "https://github.com/codebutler/Ampere/releases/latest/download/appcast.xml"
```

### Wire it into the app

In `AppDelegate.swift` (or a dedicated file):

```swift
import Sparkle

private let updater = SPUStandardUpdaterController(
    startingUpdater: true,
    updaterDelegate: nil,
    userDriverDelegate: nil
)

// Add menu item: "Check for Updates…" → action: updater.updater.checkForUpdates
```

### Each release

1. Build + notarize (above).
2. Sign the update package:
   ```bash
   ./bin/sign_update build/export/Ampere.zip
   # Outputs `sparkle:edSignature="…" length="…"`. Paste into the appcast.
   ```
3. Update `appcast.xml` with the new version block, push to wherever you host it.

## 3. Homebrew cask

Lets `brew install --cask ampere` work.

### After your first signed + notarized release on GitHub

1. Fork https://github.com/Homebrew/homebrew-cask
2. Add a cask file at `Casks/a/ampere.rb`:

```ruby
cask "ampere" do
  version "0.3.0"
  sha256 "<paste sha256 of the .zip here>"

  url "https://github.com/codebutler/Ampere/releases/download/v#{version}/Ampere-#{version}.zip"
  name "Ampere"
  desc "Menu bar app showing wattage, charger info, and battery diagnostics"
  homepage "https://github.com/codebutler/Ampere"

  livecheck do
    url :url
    strategy :github_latest
  end

  app "Ampere.app"

  zap trash: [
    "~/Library/Containers/com.codebutler.Ampere",
    "~/Library/Preferences/com.codebutler.Ampere.plist",
  ]
end
```

3. Open a PR. Homebrew maintainers review, typically takes a few days.
4. Subsequent releases: open a PR updating `version` + `sha256` (Homebrew has tooling for this — `brew bump-cask-pr`).

## 4. GitHub Releases

Each release: tag + GitHub release with the notarized .app bundled as a .zip + an appcast.xml. Recommended structure:

```
Releases/
  v0.3.0/
    Ampere-0.3.0.zip       # notarized + stapled, what users download
    Ampere-0.3.0.dmg       # optional, prettier installer
    appcast.xml            # Sparkle reads this
```

The `appcast.xml` URL goes into the Info.plist setting from §2.

## 5. App Store (alternative path)

If you want App Store distribution instead of Developer ID:

- Set bundle ID to one registered in App Store Connect.
- Change signing cert to "Apple Distribution".
- Remove Sparkle (App Store handles updates).
- Submit via `xcrun altool` / Xcode → Archive → Distribute App → App Store Connect.
- The privileged-helper-based features (Low Power Mode toggle, etc.) require additional review and aren't worth it for a free utility.

For Ampere I'd recommend **Developer ID + Sparkle + Homebrew cask** — App Store sandboxing rules are stricter and would block several features (custom hooks, possible IOReg access edge cases). The current sandbox configuration is App Store-compatible if you ever want to add it later.
