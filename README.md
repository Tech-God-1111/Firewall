# SENTINEL — ESP32-S3 Network Security Lab

SENTINEL is an experimental defensive network-security appliance for the **ESP32-S3 N16R8**. It combines a local configuration/dashboard interface, metadata-only TCP honeypot decoys, a minimal DNS query counter, bounded event history, and simple rate-based alerts.

> **Lab use only.** Run SENTINEL only on a network you own or are explicitly authorized to monitor. Do not port-forward its services or expose it to the public internet. It is not a certified firewall, IDS, or router.

## Hardware target

- ESP32-S3 N16R8 development board
- 16 MB flash
- 8 MB OPI PSRAM (the current firmware does not require PSRAM)
- USB-C data connection
- No external components required for the first firmware milestone

## Firmware location

Open firmware/SENTINEL/SENTINEL.ino in Arduino IDE 2.x.

### Arduino IDE setup

1. Install the Espressif esp32 board platform (Arduino-ESP32 3.x recommended).
2. Select **ESP32S3 Dev Module**.
3. Set flash size to **16 MB**.
4. Set PSRAM to **OPI PSRAM** if the board menu exposes the option.
5. Select a 16 MB partition scheme with an application size large enough for the sketch.
6. Select the USB port associated with the board and upload.
7. Open Serial Monitor at **115200 baud**.

The initial firmware uses the Arduino core's built-in WiFi, WebServer, WiFiUDP, and Preferences libraries. No third-party Arduino library is required.

### First boot

The board creates a WPA2 setup access point:

| Setting | Initial value |
|---|---|
| SSID | SENTINEL-LAB |
| Wi-Fi password | SentinelLab-8264 |
| Dashboard | http://192.168.4.1/ |
| Dashboard username | admin |
| Dashboard password | ChangeThis-Sentinel-Password |

Connect a phone or laptop to the setup AP, open the dashboard URL, and authenticate with the initial dashboard credentials.

**Change both default passwords in the source before using SENTINEL on a shared or trusted network.** The first version exposes HTTP without TLS; use it only on the isolated lab AP. Do not enable station mode on a shared network until you have changed the dashboard password.

The dashboard's Wi-Fi form stores station credentials in ESP32 NVS. After saving, the device attempts to join that Wi-Fi network while retaining its setup AP.

## Current features

- Local dashboard with periodic JSON polling
- Status API: GET /api/status
- Event API: GET /api/events
- Wi-Fi configuration API: POST /api/config
- Reboot API: POST /api/reboot
- TCP decoy listeners on ports 21, 23, 25, 110, and 143
- Optional disabled-by-default decoy on TCP/2222
- UDP/53 DNS query counter that responds with NXDOMAIN
- Bounded in-memory event ring buffer
- Basic high-rate connection alert rule
- Serial startup and event logging

The TCP decoys log the source IP, destination service, and timestamp/uptime metadata. They send a simple research banner and close the connection. **They do not collect usernames, passwords, commands, or application payloads.** The SSH-like decoy is disabled by default and uses port 2222; it is not an SSH server.

## Important network limitations

- SENTINEL sees connections directed to its own decoy listeners and DNS service.
- It cannot passively inspect all packets travelling through a separate router or other devices' unicast traffic.
- The DNS component is a minimal query counter/NXDOMAIN responder, not a recursive resolver or a full DNS firewall.
- Device discovery, packet capture, persistent event storage, authenticated TLS, and robust service emulation are not implemented yet.
- The rate alert is a simple prototype and can produce false positives.

## Security and privacy

- Use a dedicated isolated lab network/VLAN.
- Do not configure router port forwarding to SENTINEL.
- Do not use real account credentials against decoy services.
- Do not collect or store credentials from visitors.
- Restrict dashboard access to trusted lab users.
- HTTP Basic Authentication is not encrypted. The first release is intended for the isolated setup AP only.
- Reset Wi-Fi credentials by clearing the sentinel Preferences namespace or erasing flash.

## Repository structure

~~~text
Firewall/
├── firmware/
│   └── SENTINEL/
│       └── SENTINEL.ino
├── docs/
│   └── ROADMAP.md
├── .gitignore
└── README.md
~~~

## Roadmap

See docs/ROADMAP.md. Development is staged: validate the first boot and dashboard, harden authentication/configuration, improve event persistence, then add richer monitoring and detection.

## License

No license has been added yet. Until a license is selected, normal copyright restrictions apply.
