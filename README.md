# MASTER CONTROL | AERION
## Foundation v0.1 — Windows Core + Android Peer

Early proof of concept, not a production release. Original product vision: [MasterCtrl_source/README.md](MasterCtrl_source/README.md).

### Build
- Windows x64: install .NET 8 SDK, then run `dotnet publish WindowsCore/WindowsCore.csproj -c Release -o publish`. Run `publish/MasterControl.exe` as a regular user.
- Android: JDK 17, Android SDK 35 and Gradle 8.9; run `gradle -p AndroidPeer assembleDebug`. Install the debug APK from `AndroidPeer/app/build/outputs/apk/debug/app-debug.apk` on your own phone.
- The GitHub Actions workflow builds both packages when enabled. The Android artifact is debug-signed, not a store release.

### First LAN test
1. Connect your own Windows PC and Android phone to a trusted private Wi-Fi network or hotspot. Avoid public Wi-Fi.
2. Run Core. Leave IP blank for Level One console commands, or enter its displayed private IPv4 address for Level Two.
3. If necessary, permit Core through Windows Firewall for private networks only; do not expose TCP 7443 to the internet or forward the port.
4. On Android enter the PC IP, the full certificate SHA-256 fingerprint and the one-time code exactly as shown on the PC console. Pair within five minutes.
5. Tap System status, Open Notepad, or Open Calculator. Verify each response and app launch.
6. Test wrong fingerprint/code and a second pairing attempt: all should fail. Stop Core to revoke the session; restart to obtain fresh credentials.

### Security and scope
TLS with a per-run self-signed IP certificate, manually pinned by the user; one-time 128-bit pairing secret, in-memory bearer token, fixed action allowlist, no arbitrary shell, no elevation, no background service. Single peer per run. The token lives until Core exits; the certificate expires after 24 hours. Manual pairing only. No LAN discovery, voice, local LLM, remote file access, or Level Three yet. Android UI buttons and a Windows console are the initial interfaces. Use only on devices you own or administer. This prototype needs real-device tests and a security review before broader distribution.
