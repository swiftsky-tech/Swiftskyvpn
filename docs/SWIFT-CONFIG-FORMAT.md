# SwiftSky VPN configuration format

SwiftSky configuration files use the `.swift` extension. The file is a UTF-8 JSON document with a versioned schema. The extension is a container format; it does not define or implement a VPN protocol.

## Common structure

```json
{
  "format": "swiftsky",
  "version": 1,
  "name": "My connection",
  "protocol": "wireguard",
  "server": {
    "host": "vpn.example.net",
    "port": 51820
  },
  "settings": {},
  "credentials": {}
}
```

The example host and values are placeholders, not a working server.

## Protocol identifiers

Supported configuration types planned for the app:

- `wireguard`
- `openvpn`
- `ssh`
- `vless`
- `vmess`
- `trojan`

Each protocol has its own required fields and validation rules. A configuration must never be treated as connectable merely because it parses as JSON.

## Security requirements

- Never store passwords, private keys, tokens, or other secrets in plaintext exports by default.
- Store credentials using Android Keystore-backed encryption.
- Do not log secrets or include them in analytics.
- Validate hostnames, ports, addresses, protocol fields, and imported file size.
- Treat imported configuration files as untrusted input.
- Never fabricate endpoints, credentials, keys, or successful connection status.
- Show a connection as active only after the relevant native protocol backend confirms it.

## Connection backend requirements

A `.swift` file is metadata and configuration, not a VPN engine. Each protocol needs a compatible native backend and Android networking integration. WireGuard, OpenVPN, SSH tunnelling, and proxy protocols such as VLESS/VMess/Trojan are not interchangeable. The app must validate that the selected backend supports the chosen configuration before offering connection.

## UI flow

1. Choose a protocol.
2. Show only the fields required by that protocol.
3. Validate the entered server and authentication parameters.
4. Save a versioned `.swift` configuration.
5. Display the saved configuration in the user's list.
6. Connect only when a compatible backend is installed and the remote endpoint is real and reachable.
