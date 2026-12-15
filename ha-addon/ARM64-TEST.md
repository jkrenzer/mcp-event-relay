# Event Relay private aarch64 test app

Import only into the explicitly approved HAOS test target. Verify the archive SHA-256 from the adjacent checksum file. Extract the event_relay directory into the target's local_apps directory, reload the app store, and select the local Event Relay app. Install, leave every option at its default, and start manually. The Supervisor build uses the pinned official ARM64 Python base and hash-pinned local artifacts. It may need access to the named base registry.

Check app logs for Relay app ready on container loopback. Keep authentication disabled, every optional component off, and the optional port unmapped. Verify no HA ingress, no published port, and no tunnel or AuthPlane process running. Treat any build, permission or startup error as a test failure.

Use Stop and Uninstall on the same local app, confirm it is absent from the installed list, then remove only the imported event_relay directory after verifying its path. Do not remove any other app, repository or data.

The archive is private test material and contains no credentials. It bundles AuthPlane v0.2.4 (AGPL v3) and OpenAI tunnel-client runtime v0.0.23 (Apache 2.0) with upstream notices and the tunnel SPDX report. Neither companion starts by default. Redistribution remains subject to license review. No external discovery, login, callback, subscription or remote wake is part of this test.
