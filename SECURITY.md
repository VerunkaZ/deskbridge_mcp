# Security

DeskBridge is a portfolio project, not a hardened file-sharing service. Use a disposable workspace containing synthetic data for remote demos. The service binds to loopback. Keep the workspace private to the server's OS account and avoid untrusted local writers, concurrent path changes, shared drives and aliases. Filesystem validation is not OS isolation.

The default profile permits only listing and reading within `files/`. The expanded profile is local-only and explicitly enabled. Never tunnel it. Treat the bearer as a shared secret and rotate it after exposure. Notion's selected tools do not restrict other clients with that token. Reads can append local audit metadata.

Do not post exploit details, logs, tokens or customer data in a public issue. If available, use the repository's private vulnerability reporting channel; otherwise request a private contact before sharing details. Provide the affected version, what access is needed and the expected boundary.

Current coverage: local automated checks on synthetic fixtures. A live Notion/ngrok run and the optional workers are not certified by these tests.
