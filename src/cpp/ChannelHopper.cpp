#include <ChannelHopper.hpp>

#include <algorithm>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace {

bool isSpace(char character)
{
    return character == ' ' || character == '\t' || character == '\r' ||
           character == '\n' || character == '\f' || character == '\v';
}

bool isDigit(char character)
{
    return character >= '0' && character <= '9';
}

std::string_view trim(std::string_view text)
{
    while (!text.empty() && isSpace(text.front())) text.remove_prefix(1);
    while (!text.empty() && isSpace(text.back())) text.remove_suffix(1);
    return text;
}

template <typename Function>
void forEachLine(std::string_view text, Function&& function)
{
    while (!text.empty()) {
        const auto end = text.find('\n');
        function(text.substr(0, end));
        if (end == std::string_view::npos) return;
        text.remove_prefix(end + 1);
    }
}

std::optional<unsigned> unsignedNumber(std::string_view text)
{
    if (text.empty()) return std::nullopt;
    unsigned value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

size_t indentation(std::string_view line)
{
    size_t width = 0;
    for (const char character : line) {
        if (character == '\t') width += 8 - width % 8;
        else if (character == ' ') ++width;
        else break;
    }
    return width;
}

bool hasDisabledFlag(std::string_view text)
{
    constexpr std::string_view flag = "disabled";
    auto isWord = [](char character) {
        return (character >= 'a' && character <= 'z') ||
               (character >= 'A' && character <= 'Z') ||
               isDigit(character) || character == '_';
    };
    size_t position = 0;
    while ((position = text.find(flag, position)) != std::string_view::npos) {
        const size_t end = position + flag.size();
        if ((position == 0 || !isWord(text[position - 1])) &&
            (end == text.size() || !isWord(text[end]))) return true;
        position = end;
    }
    return false;
}

std::optional<WirelessChannel> parseFrequencyLine(std::string_view line)
{
    if (line.size() < 2 || line.front() != '*' || !isSpace(line[1])) {
        return std::nullopt;
    }
    line = trim(line.substr(1));
    size_t digits = 0;
    while (digits < line.size() && isDigit(line[digits])) ++digits;
    const auto frequency = unsignedNumber(line.substr(0, digits));
    if (!frequency || *frequency == 0 ||
        *frequency > std::numeric_limits<uint16_t>::max()) return std::nullopt;
    line.remove_prefix(digits);

    // Recent iw versions print fractional MHz for S1G frequencies. The tuner
    // uses integral MHz, so accept decimal notation only when it is exact.
    if (!line.empty() && line.front() == '.') {
        line.remove_prefix(1);
        size_t fractionalDigits = 0;
        while (fractionalDigits < line.size() && isDigit(line[fractionalDigits])) {
            if (line[fractionalDigits] != '0') return std::nullopt;
            ++fractionalDigits;
        }
        if (fractionalDigits == 0) return std::nullopt;
        line.remove_prefix(fractionalDigits);
    }
    if (line.empty() || !isSpace(line.front())) return std::nullopt;
    line = trim(line);
    constexpr std::string_view mhz = "MHz";
    if (line.substr(0, mhz.size()) != mhz) return std::nullopt;
    line.remove_prefix(mhz.size());
    if (line.empty() || !isSpace(line.front())) return std::nullopt;
    line = trim(line);
    if (line.empty() || line.front() != '[') return std::nullopt;
    line.remove_prefix(1);
    const auto close = line.find(']');
    if (close == std::string_view::npos) return std::nullopt;
    const auto channel = unsignedNumber(line.substr(0, close));
    if (!channel || *channel == 0) return std::nullopt;
    line.remove_prefix(close + 1);
    if (!line.empty() && !isSpace(line.front())) return std::nullopt;
    return WirelessChannel{static_cast<uint16_t>(*frequency), *channel};
}

} // namespace

std::optional<unsigned> parseWiphyIndex(std::string_view iwDevInfo)
{
    constexpr std::string_view field = "wiphy";
    std::optional<unsigned> index;
    bool malformed = false;
    bool found = false;
    forEachLine(iwDevInfo, [&](std::string_view line) {
        line = trim(line);
        if (line.substr(0, field.size()) != field) return;
        line.remove_prefix(field.size());
        if (!line.empty() && !isSpace(line.front())) return;
        if (found) {
            malformed = true;
            return;
        }
        found = true;
        index = unsignedNumber(trim(line));
        if (!index) malformed = true;
    });
    return malformed ? std::nullopt : index;
}

std::vector<WirelessChannel> parseSupportedChannels(std::string_view iwPhyInfo)
{
    std::vector<WirelessChannel> channels;
    std::unordered_set<uint16_t> seen;
    std::optional<WirelessChannel> pending;
    size_t pendingIndent = 0;
    bool disabled = false;
    auto finish = [&] {
        if (pending && !disabled && seen.insert(pending->frequencyMhz).second) {
            channels.push_back(*pending);
        }
        pending.reset();
    };

    forEachLine(iwPhyInfo, [&](std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty()) return;
        const auto indent = indentation(raw);
        if (line.front() == '*') {
            finish();
            pending = parseFrequencyLine(line);
            pendingIndent = indent;
            disabled = hasDisabledFlag(line);
        } else if (pending) {
            // iw prints additional per-frequency attributes on indented lines.
            // Stop at the next section so unrelated capabilities cannot disable
            // an earlier frequency.
            if (indent <= pendingIndent) finish();
            else disabled = disabled || hasDisabledFlag(line);
        }
    });
    finish();
    return channels;
}

ChannelHopper::ChannelHopper(std::vector<WirelessChannel> channels,
                           std::chrono::milliseconds dwell)
    : dwell_(dwell)
{
    if (dwell <= std::chrono::milliseconds::zero()) {
        throw std::invalid_argument("channel dwell must be positive");
    }
    std::unordered_set<uint16_t> seen;
    for (const auto& channel : channels) {
        if (seen.insert(channel.frequencyMhz).second) channels_.push_back(channel);
    }
}

bool ChannelHopper::tuneCandidate(size_t candidate, TimePoint now, const Tune& tune)
{
    while (!channels_.empty()) {
        candidate %= channels_.size();
        if (tune(channels_[candidate].frequencyMhz)) {
            currentIndex_ = candidate;
            restartDwell(now);
            return true;
        }

        rejectedFrequencies_.push_back(channels_[candidate].frequencyMhz);
        channels_.erase(channels_.begin() + static_cast<std::ptrdiff_t>(candidate));
        if (currentIndex_) {
            if (*currentIndex_ == candidate) currentIndex_.reset();
            else if (*currentIndex_ > candidate) --*currentIndex_;
        }
    }
    currentIndex_.reset();
    return false;
}

bool ChannelHopper::start(TimePoint now, const Tune& tune)
{
    if (currentIndex_) return true;
    return tuneCandidate(0, now, tune);
}

bool ChannelHopper::tick(TimePoint now, const Tune& tune)
{
    if (!currentIndex_) return start(now, tune);
    if (channels_.size() == 1 || now < deadline_) return true;
    return tuneCandidate((*currentIndex_ + 1) % channels_.size(), now, tune);
}

void ChannelHopper::restartDwell(TimePoint tuneCompleted)
{
    if (currentIndex_) deadline_ = tuneCompleted + dwell_;
}

std::optional<WirelessChannel> ChannelHopper::current() const
{
    if (!currentIndex_) return std::nullopt;
    return channels_[*currentIndex_];
}

size_t ChannelHopper::channelCount() const
{
    return channels_.size();
}

std::chrono::milliseconds ChannelHopper::timeUntilHop(TimePoint now) const
{
    if (channels_.empty() || (currentIndex_ && channels_.size() == 1)) {
        return std::chrono::milliseconds::max();
    }
    if (!currentIndex_ || now >= deadline_) return std::chrono::milliseconds::zero();
    return std::chrono::ceil<std::chrono::milliseconds>(deadline_ - now);
}

const std::vector<uint16_t>& ChannelHopper::rejectedFrequencies() const
{
    return rejectedFrequencies_;
}
