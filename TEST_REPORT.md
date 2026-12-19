# Aether Network Control 0.2.0

Built on Linux with Zig 0.13.0 targeting Windows x64. Run from the src directory with Zig on PATH. The binary needs no Zig installation at runtime. The application uses the bundled icon and dial, so regeneration is optional.

```sh
sh build.sh
g++ -std=c++17 -Wall -Wextra -Werror tests.cpp -o /tmp/anc-core && /tmp/anc-core
g++ -std=c++17 report_test.cpp -o /tmp/anc-report && /tmp/anc-report
g++ -std=c++17 ui_test.cpp $(pkg-config --cflags --libs cairo) -o /tmp/anc-ui && /tmp/anc-ui
```

- PE32+ Windows GUI x64 compiled. Resources include version information and the elevation manifest.
- Synthetic event cases passed for TCP and UDP, receive and send, IPv4 and IPv6, private and external peers. Core checks ran under AddressSanitizer and UndefinedBehaviorSanitizer with leak detection off.
- The parser now uses the connection's destination field for TCP in either direction. The UDP receive event uses the source field. Test packets are synthetic. Compare with a real download before relying on the counters.
- Calendar fixtures for 1, 7 and 30 days passed. JSON was parsed and Markdown counters checked.
- Both site URLs and units passed. The Cairo test host runs the same views as the app with synthetic inputs and checks control IDs, hit rectangles and screen bounds in both languages. Captures are from this host. No Windows desktop data is used.

## Windows 11 x64 verification

The supplied unsigned 0.2.0 executable is a PE32+ GUI application. The embedded manifest requests administrator privileges. Rebuilding the same sources with Zig 0.13.0 on Windows produced identical bytes after excluding the COFF timestamp. The distributed executable has SHA-256 `a5a384a7948c92bf88cb35e28081446be08c742be0df810ac5243fa39aefe199`.

### Installed application

- Upgraded a running 0.1.0 installation after a normal exit. Verified Russian language, configured addresses, effective alert and threshold settings, regular probes and preservation of existing daily counters and logs. Automatic blocking remained off.
- Exercised all five tabs, live language changes in both directions, invalid IPv4 rejection and cancel, manual F5 probes, tray launch, restoration, close to tray, normal exit, visible launch and persistence after restart. The two signature links opened the corresponding home pages in Firefox.
- ETW started successfully. For a 524,288-byte HTTPS transfer over TCP, the download process gained 531,237 external receive bytes and zero LAN bytes. Tunnel counters were separate. This single observation includes protocol overhead and does not establish general accuracy.

### Local test harnesses

- The C++17 core and report tests passed with MSVC. Separate source-level tests exercised a blank settings file, migration with custom values, alert and threshold changes, address validation, control geometry and hover URL selection across ten language and tab combinations.
- The application's report code generated Markdown and JSON for 1, 7 and 30 days from a private snapshot. All JSON files parsed. Calendar dates and per-application counters matched the stored records in both formats.

### Not verified

A fresh Windows profile in a disposable VM, a separate direct connection, visual confirmation of the hover text, Windows notification delivery, the native Save As workflow and firewall enforcement, persistence and rollback remain untested. No firewall rules were changed. The 500 MB figure is an estimate. These checks do not constitute a security audit.
