#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <vector>

struct WirelessChannel {
    uint16_t frequencyMhz;
    unsigned number;
};

// Parse the physical radio index from `iw dev <interface> info`.
// Ambiguous or malformed wiphy entries are rejected.
std::optional<unsigned> parseWiphyIndex(std::string_view iwDevInfo);

// Read enabled frequency entries from `iw phy <phy> info` in output order.
// Integral MHz values, including values written with a .0 suffix, are accepted.
// Passive/no-IR and radar restrictions do not exclude passive observations.
std::vector<WirelessChannel> parseSupportedChannels(std::string_view iwPhyInfo);

// Deterministic single-radio scheduler. The caller performs the physical tune
// through Tune and supplies steady-clock times. Failed frequencies are removed
// from the rotation; a lone surviving channel is left tuned continuously.
class ChannelHopper {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    using Tune = std::function<bool(uint16_t)>;

    explicit ChannelHopper(
        std::vector<WirelessChannel> channels,
        std::chrono::milliseconds dwell = std::chrono::milliseconds{250});

    // False means that no tuneable channels remain. start() is idempotent once
    // tuned; tick() also starts an unstarted scheduler.
    bool start(TimePoint now, const Tune& tune);
    bool tick(TimePoint now, const Tune& tune);

    // Slow physical tuning must not consume dwell time. Call after a Tune
    // succeeds, using the time the tuning operation actually completed.
    void restartDwell(TimePoint tuneCompleted);

    std::optional<WirelessChannel> current() const;
    size_t channelCount() const;
    // Zero when a tune is due, milliseconds::max() when no hop is needed.
    std::chrono::milliseconds timeUntilHop(TimePoint now) const;
    const std::vector<uint16_t>& rejectedFrequencies() const;

private:
    bool tuneCandidate(size_t candidate, TimePoint now, const Tune& tune);

    std::vector<WirelessChannel> channels_;
    std::vector<uint16_t> rejectedFrequencies_;
    std::chrono::milliseconds dwell_;
    std::optional<size_t> currentIndex_;
    TimePoint deadline_{};
};
