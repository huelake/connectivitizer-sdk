# Connectivitizer for React Native

`@huelake/connectivitizer-react-native`: reach a service on a device behind NAT (an ESP32, a PC, a server) from a React Native app. Sessions are encrypted end to end with a key only the device and the app hold, and run peer to peer when the networks allow it, through the relay otherwise.

The protocol is the TypeScript SDK's ([`@huelake/connectivitizer`](https://www.npmjs.com/package/@huelake/connectivitizer)). This package adds what a phone runtime does not have: UDP sockets and the phone's own addresses (a native module), and a secure random source (`expo-crypto`). The app passes none of that:

```ts
import { createClient, linkApp } from '@huelake/connectivitizer-react-native';

const client = createClient({ auth: { apiKey }, sharedKey });
const session = await client.connect('living-room-lamp', ['api']);
const state = await (await session.fetch('api', '/state')).json();
session.info.mode;   // 'direct' or 'e2e-relay'
```

Everything else (`linkApp`, `ConnectivitizerError`, the types) is re-exported from `@huelake/connectivitizer/react-native`.

## Install

```
npm install @huelake/connectivitizer @huelake/connectivitizer-react-native
npx expo install expo-crypto
```

The guide with a complete example: [https://connectivitizer.com/guides/react-native.md](https://connectivitizer.com/guides/react-native.md).

The app needs a development build (`npx expo run:android`, `npx expo run:ios`); Expo Go cannot contain the native module. On iOS, add `NSLocalNetworkUsageDescription` to the app's `ios.infoPlist`: without it iOS blocks UDP to devices in the same Wi-Fi (sessions over the internet work without it).

## What the native module does

| | Android | iOS |
|---|---|---|
| UDP | A dual-stack `DatagramChannel` bound to a port the system picks, which reports the real port. One receiving thread per socket; datagrams go to JavaScript as events. | A dual-stack BSD socket (`AF_INET6`, `IPV6_V6ONLY` off; IPv4 peers as `::ffff:a.b.c.d`) on a port the system picks. A dispatch source per socket receives; datagrams go to JavaScript as events (base64). |
| Own addresses | From `ConnectivityManager`: the IPv4 address in Wi-Fi or Ethernet, and global IPv6 addresses on Wi-Fi and mobile data. VPNs are skipped. | From `getifaddrs`: IPv4 of `en*` (Wi-Fi, Ethernet), global IPv6 of `en*` and `pdp_ip*` (mobile data). VPNs (`utun`, `ipsec`, `ppp`) and the hotspot are skipped. |

On both, the address the phone sends from to the IPv6 internet comes first.

The JavaScript side puts IPv6 addresses into canonical form and hands everything to the SDK's core, which does STUN, hole punching, KCP and the encryption.

| Where | Peer to peer |
|---|---|
| Android or iOS, development build | yes |
| Expo Go | no: every session goes through the relay (a warning is logged once) |

Relayed sessions are end-to-end encrypted like direct ones. `peerToPeerAvailable()` tells which case applies, for an app that wants to say so.

To check a development build on a phone: a session to a device in the same Wi-Fi reports `session.info.mode` as `direct`.
