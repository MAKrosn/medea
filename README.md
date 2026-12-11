# BEWARE HIS REPO IS CURRENTLY HIGHLY EXPERIMENTAL PROOF OF CONCEPT.
# ASSUME NOTHIMG IS SAFE AS IT CONTAINS HIGH CONCENTRATION OF VIBE CODED LINES
# I DO NOT TAKE RESPONSIBILITY FOR UNETHICAL USE


# Medea network map

Medea passively maps observed Wi-Fi networks and their devices, with live captured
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
sudo ./build/medea <interface> [channel] [--frames] [--graph] [--dwell-ms <milliseconds>]
sudo ./build/medea wlan0
sudo ./build/medea wlan0 6
sudo ./build/medea wlan0 --dwell-ms 500
sudo ./build/medea wlan0 --frames
sudo ./build/medea wlan0 --graph
```

## Graphical device map

Run the capture and the local browser viewer from the repository root.
The viewer requires Python 3 and uses its standard library.

```sh
./tools/run_device_graph.sh wlan0
./tools/run_device_graph.sh wlan0 6
```

Open `http://127.0.0.1:8765/`. The graph shows observed devices, including
access points seen in beacons and devices heard sending broadcast or multicast
frames. It updates about once a second.
Observed links stay visible for the capture session. Dashed links show pairs
with no recent traffic. The graph labels APs with their SSIDs when known.
The frame counts
at the bottom show whether the adapter is receiving frames and whether Medea
can decode them. Shorter target distances and
brighter links represent more captured data bytes per second over a roughly
five-second window. The layout balances these distances across shared devices,
so select a link in **Recent and idle links** for its measured rate and endpoint MACs.
Links with management or control traffic can show frames per second with zero
data bytes. Only exchanges with two known radio endpoints get links. Established
encrypted exchanges appear using the visible 802.11 headers, with no need to
capture the association or decrypt payloads. Rates measure captured 802.11
data-frame bytes, including headers and retries.

Pass the access point's channel after the interface for continuous capture on
that channel. Medea can only show devices whose frames the adapter receives.
In hopping mode, the graph shows the traffic sampled during channel visits.
Press Ctrl+C in the terminal to stop capture and the viewer.

## Capture options

The interface switches to monitor mode. By default, Medea discovers the interface's
wireless PHY and visits all enabled frequencies reported by `iw` for that PHY.
The default dwell time is 250 milliseconds per frequency; `--dwell-ms` accepts
50–60000 milliseconds and applies only when no fixed channel is given. Supplying
a channel, such as `6`, keeps capture on that channel. `--frames` adds the two most
recent captured frames below the live statistics in either mode;
`./build/medea --help` prints usage. Frame details include receiver/transmitter MACs, `tods`/`fromds`, protection and
retry flags, and an explicit BSSID when the frame layout supplies one. These
fields help diagnose captured data that cannot be assigned to a network.

Automatic scanning selects frequencies in MHz so channels with the same number
in different bands remain distinct. Disabled frequencies are excluded. The driver
still controls which changes are allowed, including frequencies marked no-IR or
radar/DFS; Medea reports and skips rejected frequencies. Press Ctrl+C to stop and
restore managed mode. Restoration failures are reported.

## Read the map

The display redraws on new captures and input, and refreshes every second when
capture is silent. Capture bursts share a redraw within 100 milliseconds; input
redraws immediately. Every redraw clears the screen and scrollback and returns the
cursor to the top. Interactive output fits the current terminal width and height, with
separate Networks, Devices, and Communications tables visible together. Longer
tables are paginated, with the latest observations first: press `n` or `p` for
pages, `r` to return to the latest page, and `q` or Ctrl+C to stop. Press `/` to edit
an ID filter: results update as you type a partial or full ID. Matching is
case-sensitive. Backspace removes a character, Enter keeps the filter and returns
to navigation, and Esc clears it. While editing, `n`, `p`, `r`, `q`, `+`, and `/`
are ID characters. Networks and devices match their own IDs; communications match
either endpoint or their observed BSSID IDs. Capture totals still include all
traffic. Page headings show the displayed range and total records. Resizing takes effect on the next
refresh. Redirected output retains the full report and clear sequences.

Press `g` to switch between the tables and the live device graph, or launch with
`--graph`. The graph groups observed unicast exchanges by endpoint, using the
access point as the hub when the capture identifies one. Each branch shows a
peer, the observed direction, and cumulative frame counts sent and received
by the hub. An `Unknown peer` branch represents receiver-only control traffic.
Older links are marked `stale`. Use `n` and `p` to browse hubs and their peers.
The same ID filter works in the graph and can bring a matching device to the
hub position. Press `/` before typing an ID containing `g`.

In automatic mode, the heading shows the current
capture frequency, scan frequency count, and dwell time. Network records
accumulate across all visited frequencies.
The capture totals show received, decoded, and rejected counts; received captures
equal decoded plus rejected captures.
`Frame types` counts management, control, data, and extension frame-control
values across all captures, including rejected subtypes. Unreadable frame controls
are counted as `?`. `Mapped frames` separates unicast, broadcast, multicast, and
the subset decoded from headers only. Rejection reasons appear on the live
screen. An empty Devices table reports when only group traffic was decoded or
when no usable unicast headers were received.
Each device and access point has a generated ID displayed in square brackets
after its MAC address, for example `02:00:00:00:00:01 [AgAAAAAB]`. IDs encode the
full 48-bit MAC address as eight standard base64 characters without padding, so
they are unique per MAC and stay the same across restarts, discovery order, and
changes in device/AP role. The same ID appears throughout the tables and frame
details.
The compact screen shows network activity and broadcast/multicast frame counts,
device transmit/receive totals, and communication frame counts in each direction.
It includes the latest BSSID and communication byte counts when the terminal is
wide enough for the full MAC addresses and IDs. The full report retains the
additional columns described below.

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
- The `Networks` table summarizes each BSSID. `Mapped` counts devices with an
  observed successful association or a connection inferred from captured traffic.
  This count retains idle and stale devices, independently of the ten-second
  `Recent` activity count. `Bcast frames`/`Bcast KiB` and
  `Mcast frames`/`Mcast KiB` show cumulative broadcast and multicast captures.
  Frames with a broadcast or multicast radio receiver address appear only as
  network statistics: they do not create device or communication rows. An uplink
  frame addressed to a unicast AP remains a device communication even when its
  final wired destination is multicast. If a group frame has no explicit BSSID,
  its counters appear in one `<unassigned>` statistics row in `Networks`.
- A separate `Devices` table shows one row per observed individual MAC address,
  including APs and devices whose network is unknown. Each row lists its role,
  all observed BSSIDs and SSIDs in the full report, connection evidence state
  (`assoc observed`, `inferred`, `pending`, or
  `disconnect seen`), latest frame evidence, captured management/data/control frame
  counts, cumulative transmitted/received traffic (`Tx`/`Rx`), retries, and time
  since the last sighting.
  Devices observed on multiple BSSIDs retain one row, with totals counted once
  from all their captured unicast exchanges. Connection state and evidence come
  from the most recently observed network link. Device `dBm` comes only from a
  frame transmitted by that device, when available.
  Pending association attempts and observed disconnects remain visible as history
  and are counted separately from mapped devices. A later data or control frame
  can provide fresh connection evidence.
- Discovery uses visible unicast 802.11 exchanges, including on protected data and
  null/QoS-null frames; decrypting application traffic is unnecessary. PS-Poll
  frames explicitly identify a station and its BSSID and can reveal a device
  waiting for buffered traffic. Other control exchanges can identify a device
  when an address matches a known access point. Every individual radio endpoint
  in a unicast exchange is retained as a device, including unknown peers and APs.
  Device addresses without an observed network link remain in the same `Devices`
  table with `-` for the network
  and an `unassigned` state. Known access points remain visible with an `AP` role.
  Data frames with both DS flags clear identify their BSSID in address 3;
  transmitter and receiver devices are mapped to that BSSID without assuming it
  represents an access point. Four-address WDS frames have no unique BSSID and
  leave their observed device addresses unassigned.
- The `Communications` table combines both directions into one row per unordered
  MAC-address pair: A to B and B to A share the same entry. The key contains only
  those endpoint addresses; changing BSSID, frame type/subtype, or capture
  frequency cannot split an exchange. `Up frames` and
  `Up KiB` count endpoint A to B; `Down frames` and `Down KiB` count B to A.
  Known AP/device pairs place the device in A and the AP in B.
  Other endpoint pairs use stable MAC-address order, so the direction labels
  describe the displayed endpoints rather than an inferred Internet uplink.
  `MHz` shows the latest available capture frequency. BSSID and network are
  metadata, rather than part of the key; conflicting observed BSSIDs show `<multiple>`
  instead of assigning a single network. `Network` shows the SSID
  when known and `<unknown>` otherwise; unavailable address or frequency fields
  show `-`. ACK/CTS frames with only a receiver address remain visible with an
  unknown peer and a downlink count. Mapping a control exchange to a network
  requires a known access point on a compatible capture frequency.
- The `Unparsed captures` table accounts for captures that could not be decoded,
  grouped by rejection category with capture count, raw byte count, and last
  sighting. This keeps truncated, bad-FCS, and unsupported input visible without
  assigning unreliable identities to networks or devices.

Connection states describe captured evidence, rather than a complete current
client list from the access point. Passive capture cannot enumerate completely
silent devices. A device may disconnect or roam while the receiver is listening
elsewhere, and silence alone never marks it disconnected.

Rates measure captured 802.11 bytes, including headers, retransmissions, and any
indicated captured FCS/padding, but excluding radiotap. They are not application
payload throughput or total network traffic. One adapter listens on one frequency
at a time: automatic mode samples each frequency in turn, and misses traffic while
listening elsewhere. The five-second rate windows and record-aging intervals use
elapsed time, including time spent on other frequencies. A long scan cycle can
therefore yield zero rates, `no recent data`, or `stale` for a network that is still
active. Increasing dwell time collects longer samples but lengthens the interval
between visits to other frequencies. Broadcast/multicast traffic contributes
network counters without creating station identities or communication rows.
Control traffic without an explicit or inferred BSSID, and four-address WDS data
without a unique BSSID, appears in the unassigned counters.
Communications byte totals measure captured MAC bytes, including any captured
FCS/padding, while rejected capture byte totals include the raw radiotap capture.
Each capture with a usable MAC header contributes once either to a communication row or to the
broadcast/multicast statistics in `Networks`, including the unassigned statistics
row. The sum of communication frame counts and these group frame counts equals
the decoded capture count. Other network and device counters summarize
overlapping observations and should not be added to that total.

## Parser scope

The parser accepts version-0 radiotap captures containing supported ordinary
management, data, and legacy control layouts. It reads early radiotap metadata
through antenna signal and normalizes indicated FCS and data-header padding.
Complete supported MAC headers can identify devices and communications even when
their payload is truncated, has malformed information elements, or uses an
unsupported block-acknowledgment body. These captures count as `header-only`,
with the original payload-decoding reason retained in the full report. Their
management bodies never infer SSIDs or association results.
Truncated headers, captures marked bad-FCS, reserved layouts, MAC extension
frames, and unsupported newer control header formats remain rejected and counted
by reason. FCS is not independently recomputed. Protected or fragmented
management bodies are not used to infer SSIDs or association results.
