# Medea network map

Medea passively maps observed Wi-Fi networks and stations, with live captured
activity. It runs on Linux and needs a wireless interface supporting monitor
mode, root privileges, and the `ip` and `iw` commands.

## Build and test

Requires CMake 3.16 or later and a C++17 compiler.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

The tests use synthetic frames and timestamps; they require no wireless hardware
or root privileges.

## Run

```sh
sudo ./build/medea <interface> [channel] [--frames]
sudo ./build/medea wlan0 6
sudo ./build/medea wlan0 --frames
```

The interface switches to monitor mode. Omitting the channel skips channel
selection; there is no channel hopping. Press Ctrl+C to stop and restore managed
mode. Restoration failures are reported. `--frames` prints individual frames
instead of the live map; `./build/medea --help` prints usage.

## Read the map

The display refreshes every second, including when capture is silent. Redirected
output contains plain snapshots without terminal escape sequences.

- Networks are identified by BSSID; two BSSIDs advertising the same SSID remain
  separate records. SSIDs are escaped and shortened for display. `MHz` is capture
  frequency, and `dBm` is the latest available signal from the BSSID transmitter;
  unavailable metadata appears as `-`.
- `Data/s`, `Mgmt/s`, `Up KiB/s`, and `Down KiB/s` use a rolling five-second window
  of one-second buckets. Startup uses the available observation interval, with a
  minimum of one second. Data counters include null/QoS-null data-type frames.
- `Recent` counts stations with data-type frames observed in the last ten
  seconds. Networks without such frames show `no recent data`. Networks, stations,
  and links become `stale` after thirty seconds without observations; records
  remain in the map.
- Station links show the latest observed evidence: `data observed`,
  `assoc requested`, `assoc succeeded`, or `disconnect seen`, plus cumulative
  captured traffic and retries. Evidence and silence do not establish a
  station's current connection state.

Rates measure captured 802.11 bytes, including headers, retransmissions, and any
indicated captured FCS/padding, but excluding radiotap. They are not application
payload throughput or total network traffic. Observations cover only the
monitored channel. Broadcast/multicast traffic contributes network counters
without creating station identities. Control traffic without an explicit BSSID,
and data without a unique infrastructure BSSID (including ad-hoc/WDS data),
appears in the unassigned counters.

## Parser scope

The parser accepts version-0 radiotap captures containing supported ordinary
management, data, and legacy control layouts. It reads early radiotap metadata
through antenna signal and normalizes indicated FCS and data-header padding.
Truncated headers/bodies, malformed information-element lengths, captures marked
bad-FCS, reserved layouts, MAC extension frames, and unsupported newer control
formats are rejected. FCS is not independently recomputed, and protected or
fragmented management bodies are not used to infer SSIDs or association results.
