# SENTINEL Roadmap

## Milestone 0 — First firmware baseline (current)

- [x] ESP32-S3 Arduino sketch
- [x] WPA2 setup access point
- [x] HTTP dashboard and JSON status/events endpoints
- [x] HTTP Basic Authentication
- [x] NVS storage for optional station Wi-Fi credentials
- [x] Metadata-only TCP decoy listeners
- [x] UDP DNS query counter with NXDOMAIN response
- [x] Bounded in-memory event history
- [x] Simple connection-rate alert
- [ ] Compile and upload on the actual N16R8 board
- [ ] Validate boot log, AP access, authentication, and dashboard
- [ ] Verify each enabled listener from a second lab device
- [ ] Verify memory stability during a sustained test

## Milestone 1 — Reliability and hardening

- Replace the temporary JSON field extractor with a proper bounded JSON parser.
- Add password-change UI and enforce a non-default admin password.
- Add request-size limits and input validation.
- Add a configurable service enable/disable API.
- Add a safe configuration reset workflow.
- Add watchdog-friendly client handling and avoid blocking delays.
- Add event pagination and bounded response sizes.
- Add persistent event summaries without storing sensitive payloads.

## Milestone 2 — Network visibility

- Add DHCP lease observations for clients associated with the SENTINEL AP.
- Add local interface and link-health statistics.
- Add DNS query-name logging only as an explicit opt-in setting, with privacy warnings.
- Add event export in CSV and JSON.
- Clearly distinguish observed local traffic from traffic that the ESP32 cannot see.

## Milestone 3 — Detection

- Add configurable thresholds and cooldowns.
- Add per-source connection rate windows.
- Add service-specific event counts.
- Add alert acknowledgement and severity filters.
- Add false-positive controls and test fixtures.

## Milestone 4 — Dashboard

- Add service controls, configuration validation, and safer credential handling.
- Add event filtering and pagination.
- Add historical charts based on aggregated counters.
- Add system diagnostics: uptime, heap, flash, reset reason, Wi-Fi RSSI.
- Add responsive mobile layout refinements.

## Acceptance tests

1. Device boots without a reboot loop and prints the SENTINEL version.
2. A client can join the setup AP using the documented credentials.
3. Dashboard prompts for HTTP Basic Authentication.
4. /api/status returns valid JSON.
5. /api/events returns valid JSON and events appear after test connections.
6. Each enabled TCP decoy logs one metadata-only event and closes cleanly.
7. UDP/53 increments the DNS counter and responds with NXDOMAIN.
8. Reboot endpoint restarts the board after returning its response.
9. A 30-minute idle test does not leak heap or reset the device.
10. No password, payload, or command content appears in logs.

## Safe test environment

Use two devices you control: the ESP32-S3 and a laptop/phone connected to its isolated setup AP. Test only the documented SENTINEL service endpoints. Do not scan unrelated networks, and do not expose the device to the internet.
