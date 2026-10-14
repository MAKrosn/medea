#include <ChannelHopper.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using TimePoint = ChannelHopper::TimePoint;

void check(bool condition, const std::string &message)
{
    if (!condition)
        throw std::runtime_error(message);
}

TimePoint at(int milliseconds)
{
    return TimePoint{} + std::chrono::milliseconds(milliseconds);
}

bool hasChannel(const std::vector<WirelessChannel> &channels, uint16_t frequency,
                unsigned number)
{
    return std::any_of(channels.begin(), channels.end(), [&](const auto &channel) {
        return channel.frequencyMhz == frequency && channel.number == number;
    });
}

void currentIs(const ChannelHopper &hopper, uint16_t frequency)
{
    check(hopper.current().has_value(), "expected a current channel");
    check(hopper.current()->frequencyMhz == frequency,
          "unexpected current frequency: expected " + std::to_string(frequency) +
              ", got " + std::to_string(hopper.current()->frequencyMhz));
}

void testWiphyParser()
{
    const auto index = parseWiphyIndex(
        "Interface wlan0\n\tifindex 7\n\twdev 0x1\n\taddr 02:00:00:00:00:01\n"
        "\ttype monitor\n\twiphy 3\n\tchannel 36 (5180 MHz), width: 20 MHz\n");
    check(index && *index == 3, "interface wiphy index not discovered");
    const auto zero = parseWiphyIndex("  wiphy\t0  \r\n");
    check(zero && *zero == 0, "wiphy zero and surrounding whitespace rejected");
    const auto maximum = parseWiphyIndex(
        "\twiphy " + std::to_string(std::numeric_limits<unsigned>::max()) + "\n");
    check(maximum && *maximum == std::numeric_limits<unsigned>::max(),
          "largest representable wiphy index rejected");
}

void testMalformedWiphyParser()
{
    const std::vector<std::string> malformed{
        "", "Interface wlan0\n\tifindex 7\n", "Wiphy phy3\n", "wiphy\n",
        "wiphy -1\n", "wiphy +3\n", "wiphy 3garbage\n", "wiphy 3 extra\n",
        "notwiphy 3\n", "prefix wiphy 3\n", "wiphy 3.0\n",
        "wiphy 999999999999999999999999999999999999\n",
        "wiphy 1\nwiphy 2\n", "wiphy 1\nwiphy 1\n",
    };
    for (const auto &input : malformed)
        check(!parseWiphyIndex(input), "malformed wiphy index accepted: " + input);
}

void testSupportedChannelsAcrossBands()
{
    const auto channels = parseSupportedChannels(
        "Wiphy phy3\n"
        "\tBand 1:\n"
        "\t\tFrequencies:\n"
        "\t\t\t* 2412 MHz [1] (20.0 dBm)\n"
        "\t\t\t* 2437 MHz [6] (20.0 dBm)\n"
        "\t\t\t* 2462 MHz [11] (20.0 dBm)\n"
        "\tBand 2:\n"
        "\t\tFrequencies:\n"
        "\t\t\t* 5180 MHz [36] (23.0 dBm)\n"
        "\t\t\t* 5260 MHz [52] (20.0 dBm) (radar detection)\n"
        "\t\t\t  DFS state: usable (for 14320 sec)\n"
        "\tBand 4:\n"
        "\t\tFrequencies:\n"
        "\t\t\t* 5935.0 MHz [2] (12.0 dBm) (no IR)\n"
        "\t\t\t* 5955.0 MHz [1] (12.0 dBm) (no IR)\n");
    check(channels.size() == 7, "did not collect every usable advertised frequency");
    check(hasChannel(channels, 2412, 1) && hasChannel(channels, 2437, 6) &&
              hasChannel(channels, 2462, 11),
          "2.4 GHz channels missing");
    check(hasChannel(channels, 5180, 36) && hasChannel(channels, 5260, 52),
          "5 GHz or radar channel missing from passive capture plan");
    check(hasChannel(channels, 5935, 2) && hasChannel(channels, 5955, 1),
          "6 GHz integral decimal or no-IR channel missing");
    check(hasChannel(channels, 2412, 1) && hasChannel(channels, 5955, 1),
          "overlapping channel numbers across bands must retain both frequencies");
}

void testDisabledAndDuplicateChannels()
{
    const auto channels = parseSupportedChannels(
        "\t* 2412 MHz [1] (20.0 dBm)\n"
        "\t* 2412.0 MHz [1] (20.0 dBm)\n"
        "\t* 2437 MHz [6] (disabled)\n"
        "\t* 2462 MHz [11] (20.0 dBm) (disabled)\n"
        "\t* 5180 MHz [36] (23.0 dBm) (no IR)\n"
        "\t* 5260 MHz [52] (20.0 dBm) (radar detection)\n");
    check(channels.size() == 3, "disabled frequencies or duplicate entries retained");
    check(hasChannel(channels, 2412, 1), "usable duplicate frequency lost");
    check(hasChannel(channels, 5180, 36), "no-IR channel excluded from passive monitoring");
    check(hasChannel(channels, 5260, 52), "radar channel excluded from passive monitoring");
}

void testMalformedSupportedChannels()
{
    const auto channels = parseSupportedChannels(
        "\tFrequencies:\n"
        "\t* 2412.5 MHz [1] (20.0 dBm)\n"
        "\t* -2412 MHz [1] (20.0 dBm)\n"
        "\t* 65536 MHz [1] (20.0 dBm)\n"
        "\t* 999999999999999999999999999999 MHz [1]\n"
        "\t* 2412junk MHz [1]\n"
        "\t* 2412 MHz [1junk]\n"
        "\t* 2412 MHz [-1]\n"
        "\t* 2412 MHz [999999999999999999999999999999]\n"
        "\t* 2412 MHz [1\n"
        "\t* 2412 [1]\n"
        "\t* MHz [1]\n"
        "\t* 5180 MHz [36] (23.0 dBm)\n");
    check(channels.size() == 1 && hasChannel(channels, 5180, 36),
          "malformed or unrepresentable channel entry was accepted");
    check(parseSupportedChannels("").empty(), "empty phy output yielded channels");
    check(parseSupportedChannels("Wiphy phy0\n\tBand 1:\n").empty(),
          "phy output without frequencies yielded channels");
}

void testRotationAndDeadlines()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return true;
    };
    check(!hopper.current(), "unstarted hopper already has a channel");
    check(hopper.start(at(1000), tune), "could not start valid hop plan");
    currentIs(hopper, 2412);
    check(hopper.timeUntilHop(at(1000)) == 250ms, "initial dwell deadline incorrect");
    check(hopper.tick(at(1249), tune), "early tick stopped capture");
    check(tuned.size() == 1, "tuned before dwell expired");
    check(hopper.timeUntilHop(at(1249)) == 1ms, "remaining dwell incorrect");
    check(hopper.timeUntilHop(at(1249) + 500us) == 1ms,
          "fractional-millisecond dwell rounded down into a polling spin");
    check(hopper.timeUntilHop(at(1250)) == 0ms, "due hop should have zero delay");
    check(hopper.tick(at(1250), tune), "exact-deadline hop failed");
    currentIs(hopper, 5180);
    check(hopper.tick(at(1500), tune), "second hop failed");
    currentIs(hopper, 5955);
    check(hopper.tick(at(1750), tune), "wraparound hop failed");
    currentIs(hopper, 2412);
    check(tuned == std::vector<uint16_t>({2412, 5180, 5955, 2412}),
          "rotation did not visit every frequency before wrapping");
    check(hopper.channelCount() == 3 && hopper.rejectedFrequencies().empty(),
          "successful rotation changed usable frequencies");
}

void testDelayedTickDoesNotCatchUp()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return true;
    };
    check(hopper.start(at(0), tune), "start failed");
    check(hopper.timeUntilHop(at(10000)) == 0ms, "overdue delay must be clamped to zero");
    check(hopper.tick(at(10000), tune), "delayed tick failed");
    currentIs(hopper, 5180);
    check(tuned.size() == 2, "delayed tick rapidly retuned through missed dwells");
    check(hopper.timeUntilHop(at(10000)) == 250ms,
          "delayed tick did not grant the new channel a full dwell");
    check(hopper.tick(at(10000), tune) && tuned.size() == 2,
          "repeated tick at one time caused a tuning spin");
    check(hopper.tick(at(10250), tune), "post-delay deadline failed");
    currentIs(hopper, 5955);
}

void testInitialTuneFailure()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return frequency != 2412;
    };
    check(hopper.start(at(0), tune), "one rejected initial frequency stopped capture");
    currentIs(hopper, 5180);
    check(tuned == std::vector<uint16_t>({2412, 5180}),
          "start did not immediately skip the rejected frequency");
    check(hopper.channelCount() == 2 &&
              hopper.rejectedFrequencies() == std::vector<uint16_t>({2412}),
          "initial failure not removed and reported");
    check(hopper.tick(at(250), tune) && hopper.tick(at(500), tune),
          "rotation stopped after one failure");
    check(tuned == std::vector<uint16_t>({2412, 5180, 5955, 5180}),
          "rejected initial frequency was attempted again");
}

void testLaterTuneFailure()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return frequency != 5180;
    };
    check(hopper.start(at(0), tune), "start failed");
    check(hopper.tick(at(250), tune), "one rejected hop stopped capture");
    currentIs(hopper, 5955);
    check(tuned == std::vector<uint16_t>({2412, 5180, 5955}),
          "later failure did not advance immediately to the next channel");
    check(hopper.rejectedFrequencies() == std::vector<uint16_t>({5180}) &&
              hopper.channelCount() == 2,
          "later rejection not removed and reported");
    check(hopper.timeUntilHop(at(250)) == 250ms,
          "successful fallback did not receive full dwell");
    check(hopper.tick(at(500), tune) && hopper.tick(at(750), tune),
          "subsequent rotation failed");
    check(tuned == std::vector<uint16_t>({2412, 5180, 5955, 2412, 5955}),
          "rejected later frequency was attempted again");
}

void testAllInitialTunesFail()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return false;
    };
    check(!hopper.start(at(0), tune), "all rejected channels reported successful start");
    check(!hopper.current() && hopper.channelCount() == 0,
          "failed plan retained a current or usable channel");
    check(tuned == std::vector<uint16_t>({2412, 5180, 5955}) &&
              hopper.rejectedFrequencies() == tuned,
          "each rejected frequency should be attempted and reported once");
    check(!hopper.tick(at(250), tune) && !hopper.start(at(500), tune),
          "exhausted plan restarted without channels");
    check(tuned.size() == 3, "exhausted plan retried rejected frequencies");
    check(hopper.timeUntilHop(at(1000)) > 0ms,
          "exhausted plan advertised an immediate retry loop");
}

void testAllLaterTunesFail()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return tuned.size() == 1;
    };
    check(hopper.start(at(0), tune), "initial tune failed");
    check(!hopper.tick(at(250), tune), "all failed later tunes did not stop capture");
    check(tuned == std::vector<uint16_t>({2412, 5180, 5955, 2412}),
          "later failure did not try each alternative and the previous channel once");
    check(!hopper.current() && hopper.channelCount() == 0,
          "all later failures retained stale current channel state");
    check(hopper.rejectedFrequencies() == std::vector<uint16_t>({5180, 5955, 2412}),
          "later exhaustion did not report every rejected frequency");
    check(!hopper.tick(at(500), tune) && tuned.size() == 4,
          "exhausted later rotation retried failed frequencies");
}

void testFallbackToSingleSurvivor()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return frequency == 2412;
    };
    check(hopper.start(at(0), tune) && hopper.tick(at(250), tune),
          "capture stopped despite a working original channel");
    currentIs(hopper, 2412);
    check(tuned == std::vector<uint16_t>({2412, 5180, 5955, 2412}),
          "fallback did not re-establish the original frequency after failures");
    check(hopper.channelCount() == 1, "failed alternatives retained in channel plan");
    check(hopper.tick(at(500), tune) && hopper.tick(at(10000), tune) && tuned.size() == 4,
          "single surviving frequency was needlessly retuned");
    check(hopper.timeUntilHop(at(10000)) == std::chrono::milliseconds::max(),
          "single surviving frequency scheduled another tune");
}

void testDwellStartsAfterTuneCompletes()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return true;
    };
    check(hopper.start(at(0), tune), "start failed");
    hopper.restartDwell(at(400));
    check(hopper.timeUntilHop(at(400)) == 250ms,
          "initial slow tune consumed the channel dwell");
    check(hopper.tick(at(649), tune) && tuned.size() == 1,
          "initial channel hopped before its complete dwell");
    check(hopper.tick(at(650), tune), "hop after adjusted deadline failed");
    currentIs(hopper, 5180);
    hopper.restartDwell(at(1050));
    check(hopper.timeUntilHop(at(1050)) == 250ms,
          "later slow tune consumed the channel dwell");
    check(hopper.tick(at(1299), tune) && tuned.size() == 2,
          "later channel hopped before its complete dwell");
    check(hopper.tick(at(1300), tune) && tuned.size() == 3,
          "later adjusted deadline did not allow a hop");
}

void testSingleChannel()
{
    ChannelHopper hopper({{2412, 1}}, 250ms);
    unsigned attempts = 0;
    const auto tune = [&](uint16_t frequency) {
        ++attempts;
        return frequency == 2412;
    };
    check(hopper.start(at(0), tune), "single channel start failed");
    check(hopper.tick(at(250), tune) && hopper.tick(at(10000), tune),
          "single channel capture stopped");
    check(attempts == 1, "single-channel plan needlessly retuned");
    check(hopper.timeUntilHop(at(10000)) == std::chrono::milliseconds::max(),
          "single-channel plan should not schedule another hop");
    currentIs(hopper, 2412);
}

void testEmptyPlan()
{
    ChannelHopper hopper({}, 250ms);
    unsigned attempts = 0;
    const auto tune = [&](uint16_t) {
        ++attempts;
        return true;
    };
    check(!hopper.start(at(0), tune) && !hopper.tick(at(250), tune),
          "empty plan reported successful capture");
    check(attempts == 0 && !hopper.current() && hopper.channelCount() == 0,
          "empty plan tried to tune or fabricated a channel");
    check(hopper.rejectedFrequencies().empty(), "empty plan reported a rejected channel");
    check(hopper.timeUntilHop(at(500)) > 0ms, "empty plan would cause a polling spin");
}

void testDuplicateFrequencyPlan()
{
    ChannelHopper hopper({{2412, 1}, {2412, 1}, {5955, 1}, {5955, 1}}, 250ms);
    std::vector<uint16_t> tuned;
    const auto tune = [&](uint16_t frequency) {
        tuned.push_back(frequency);
        return true;
    };
    check(hopper.channelCount() == 2, "constructor retained duplicate frequencies");
    check(hopper.start(at(0), tune) && hopper.tick(at(250), tune) &&
              hopper.tick(at(500), tune),
          "deduplicated plan failed");
    check(tuned == std::vector<uint16_t>({2412, 5955, 2412}),
          "plan must deduplicate frequencies while keeping distinct bands");
}

void testStartLifecycle()
{
    ChannelHopper hopper({{2412, 1}, {5180, 36}}, 250ms);
    unsigned attempts = 0;
    const auto tune = [&](uint16_t) {
        ++attempts;
        return true;
    };
    check(hopper.tick(at(0), tune), "tick on an unstarted hopper did not start capture");
    currentIs(hopper, 2412);
    check(hopper.start(at(100), tune) && attempts == 1,
          "start on a running hopper needlessly retuned");
    check(hopper.timeUntilHop(at(100)) == 150ms,
          "idempotent start changed the original dwell deadline");
}

void testDwellValidation()
{
    for (const auto dwell : {0ms, -1ms}) {
        bool rejected = false;
        try {
            ChannelHopper hopper({{2412, 1}}, dwell);
        } catch (const std::invalid_argument &) {
            rejected = true;
        }
        check(rejected, "nonpositive channel dwell must be rejected");
    }
    ChannelHopper hopper({{2412, 1}, {5180, 36}}, 1ms);
    check(hopper.start(at(0), [](uint16_t) { return true; }),
          "positive millisecond dwell rejected");
    check(hopper.timeUntilHop(at(0)) == 1ms, "minimum positive dwell changed");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"interface wiphy discovery", testWiphyParser},
        {"strict wiphy index parsing", testMalformedWiphyParser},
        {"supported frequencies across 2.4, 5 and 6 GHz", testSupportedChannelsAcrossBands},
        {"disabled and duplicate frequencies", testDisabledAndDuplicateChannels},
        {"malformed and fractional frequency parsing", testMalformedSupportedChannels},
        {"all-channel rotation and exact deadlines", testRotationAndDeadlines},
        {"delayed ticks and tuning spin prevention", testDelayedTickDoesNotCatchUp},
        {"initial tune failure recovery", testInitialTuneFailure},
        {"later tune failure recovery", testLaterTuneFailure},
        {"all initial tunes rejected", testAllInitialTunesFail},
        {"all later tunes rejected", testAllLaterTunesFail},
        {"fallback to a single surviving frequency", testFallbackToSingleSurvivor},
        {"dwell starts after slow tuning completes", testDwellStartsAfterTuneCompletes},
        {"single-channel capture", testSingleChannel},
        {"empty channel plan", testEmptyPlan},
        {"frequency-based plan deduplication", testDuplicateFrequencyPlan},
        {"start lifecycle", testStartLifecycle},
        {"dwell validation", testDwellValidation},
    };
    size_t failures = 0;
    for (const auto &test : tests) {
        try {
            test.second();
            std::cout << "PASS " << test.first << '\n';
        } catch (const std::exception &error) {
            ++failures;
            std::cerr << "FAIL " << test.first << ": " << error.what() << '\n';
        }
    }
    std::cout << (tests.size() - failures) << '/' << tests.size() << " tests passed\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
