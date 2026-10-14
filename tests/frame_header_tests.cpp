#include <FrameParser.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
const std::array<uint8_t, 6> receiver{0x02, 0, 0, 0, 0, 1};
const std::array<uint8_t, 6> transmitter{0x02, 0, 0, 0, 0, 2};
const std::array<uint8_t, 6> bssid{0x02, 0, 0, 0, 0, 3};

void check(bool condition, const std::string& message)
{
    if (!condition)
        throw std::runtime_error(message);
}

Bytes header(uint8_t type, uint8_t subtype, size_t length, uint8_t flags = 0)
{
    Bytes bytes(length);
    if (length)
        bytes[0] = static_cast<uint8_t>((subtype << 4) | (type << 2));
    if (length >= 2)
        bytes[1] = flags;
    if (length >= 10)
        std::copy(receiver.begin(), receiver.end(), bytes.begin() + 4);
    if (length >= 16)
        std::copy(transmitter.begin(), transmitter.end(), bytes.begin() + 10);
    if (length >= 22)
        std::copy(bssid.begin(), bssid.end(), bytes.begin() + 16);
    return bytes;
}

Bytes capture(const Bytes& mac)
{
    Bytes bytes{0, 0, 8, 0, 0, 0, 0, 0};
    bytes.insert(bytes.end(), mac.begin(), mac.end());
    return bytes;
}

Bytes captureWithFlags(const Bytes& mac, uint8_t flags)
{
    Bytes bytes{0, 0, 9, 0, 2, 0, 0, 0, flags};
    bytes.insert(bytes.end(), mac.begin(), mac.end());
    return bytes;
}

Frame recover(const Bytes& bytes)
{
    Frame frame;
    FrameParseError error = FrameParseError::BadFcs;
    check(parseCaptureHeader(bytes.data(), bytes.size(), frame, &error),
          "known complete MAC header was not recovered");
    check(frame.headerOnly && error == FrameParseError::None,
          "recovery must mark header-only parsing and clear the error");
    return frame;
}

void reject(const Bytes& bytes, FrameParseError expected)
{
    Frame frame;
    frame.bytes = {1, 2, 3};
    frame.headerOnly = true;
    frame.frequencyMhz = 1234;
    FrameParseError error = FrameParseError::None;
    check(!parseCaptureHeader(bytes.data(), bytes.size(), frame, &error),
          "unsafe or incomplete MAC header was recovered");
    check(error == expected, "header rejection reason changed");
    check(frame.bytes == Bytes({1, 2, 3}) && frame.headerOnly && frame.frequencyMhz == 1234,
          "failed recovery must leave caller output unchanged");
}

void allSupportedManagementHeaders()
{
    for (uint8_t subtype = 0; subtype < 16; ++subtype) {
        const auto bytes = capture(header(0, subtype, 24));
        if (subtype == 7 || subtype == 15) {
            reject(bytes, FrameParseError::UnsupportedMacLayout);
            continue;
        }
        const auto frame = recover(bytes);
        check(frame.type == 0 && frame.subtype == subtype && frame.hasTransmitter &&
              frame.receiver == receiver && frame.transmitter == transmitter,
              "management header identities must be available independently of the body");
    }
}

void malformedManagementElements()
{
    auto mac = header(0, 0, 28);
    mac.insert(mac.end(), {0, 8, 'x'});
    const auto bytes = capture(mac);
    Frame frame;
    FrameParseError error = FrameParseError::None;
    check(!parseFrame(bytes.data(), bytes.size(), frame, &error) &&
          error == FrameParseError::MalformedInformationElements,
          "strict parsing must still reject malformed information elements");
    const auto recovered = recover(bytes);
    check(recovered.bytes == mac && recovered.receiver == receiver &&
          recovered.transmitter == transmitter,
          "malformed elements must not erase intact header identities");
}

void truncatedAndProtectedManagementBodies()
{
    for (uint8_t flags : {uint8_t{0}, uint8_t{0x40}, uint8_t{0x04}}) {
        const auto mac = header(0, 8, 24, flags);
        const auto bytes = capture(mac);
        Frame strict;
        FrameParseError error = FrameParseError::None;
        check(!parseFrame(bytes.data(), bytes.size(), strict, &error) &&
              error == FrameParseError::TruncatedMacFrame,
              "strict beacon parsing must retain its fixed-body requirements");
        check(recover(bytes).bytes == mac,
              "header recovery must not consume a protected or incomplete beacon body");
    }
    const auto ordered = capture(header(0, 13, 28, 0x80));
    check(recover(ordered).bytes.size() == 28, "ordered management needs its complete header");
    reject(capture(header(0, 13, 27, 0x80)), FrameParseError::TruncatedMacFrame);
    reject(capture(header(0, 0, 24, 0x01)), FrameParseError::MalformedMacFrame);
}

void allSupportedDataHeaders()
{
    for (uint8_t subtype = 0; subtype < 16; ++subtype) {
        for (uint8_t ds = 0; ds < 4; ++ds) {
            const size_t length = 24 + (ds == 3 ? 6 : 0) + (subtype & 8 ? 2 : 0);
            const auto bytes = capture(header(2, subtype, length, ds));
            if (subtype == 13) {
                reject(bytes, FrameParseError::UnsupportedMacLayout);
                continue;
            }
            const auto frame = recover(bytes);
            check(frame.type == 2 && frame.subtype == subtype && frame.hasTransmitter &&
                  frame.receiver == receiver && frame.transmitter == transmitter,
                  "data header identities must not depend on DS flags or payload");
            auto shortMac = header(2, subtype, length, ds);
            shortMac.pop_back();
            reject(capture(shortMac), FrameParseError::TruncatedMacFrame);
        }
    }
}

void dataPayloadRemainsStrict()
{
    const auto bytes = capture(header(2, 0, 24, 0x41));
    Frame frame;
    FrameParseError error = FrameParseError::None;
    check(!parseFrame(bytes.data(), bytes.size(), frame, &error) &&
          error == FrameParseError::TruncatedMacFrame,
          "strict data parsing must retain the payload requirement");
    check(recover(bytes).hasTransmitter, "protected data must still expose radio endpoints");
    const auto orderedWds = capture(header(2, 8, 36, 0x83));
    check(recover(orderedWds).bytes.size() == 36,
          "four-address QoS frames must retain the full ordered MAC header");
    reject(capture(header(2, 8, 35, 0x83)), FrameParseError::TruncatedMacFrame);
}

void blockAckHeadersWithoutBodies()
{
    for (uint8_t subtype : {uint8_t{8}, uint8_t{9}}) {
        const auto bytes = capture(header(1, subtype, 16));
        Frame strict;
        FrameParseError error = FrameParseError::None;
        check(!parseFrame(bytes.data(), bytes.size(), strict, &error) &&
              error == FrameParseError::TruncatedMacFrame,
              "strict block-ack parsing must still require its control/body fields");
        const auto frame = recover(bytes);
        check(frame.hasTransmitter && frame.receiver == receiver &&
              frame.transmitter == transmitter,
              "complete BAR/BA headers must retain their RA/TA pair");
        auto variant = header(1, subtype, 18);
        variant[16] = 0x08;
        const auto unsupported = capture(variant);
        check(!parseFrame(unsupported.data(), unsupported.size(), strict, &error) &&
              error == FrameParseError::UnsupportedMacLayout,
              "strict BA variant validation must remain unchanged");
        check(recover(unsupported).bytes == variant,
              "unknown block-ack bodies must not prevent ordinary RA/TA header accounting");
        reject(capture(header(1, subtype, 15)), FrameParseError::TruncatedMacFrame);
    }
}

void controlReceiverAndTransmitterSemantics()
{
    for (uint8_t subtype = 10; subtype <= 15; ++subtype) {
        const size_t length = subtype == 12 || subtype == 13 ? 10 : 16;
        const auto frame = recover(capture(header(1, subtype, length)));
        check(frame.receiver == receiver && frame.hasTransmitter == (subtype <= 11),
              "ACK/CTS and CF-End must not invent a transmitter");
        if (frame.hasTransmitter)
            check(frame.transmitter == transmitter, "PS-Poll/RTS transmitter changed");
        else
            check(frame.transmitter == std::array<uint8_t, 6>{},
                  "receiver-only controls must leave transmitter empty");
        reject(capture(header(1, subtype, length - 1)), FrameParseError::TruncatedMacFrame);
    }
}

void unsupportedLayoutsAreNotGuessed()
{
    for (uint8_t subtype = 0; subtype < 8; ++subtype)
        reject(capture(header(1, subtype, 32)), FrameParseError::UnsupportedMacLayout);
    for (uint8_t subtype = 0; subtype < 16; ++subtype)
        reject(capture(header(3, subtype, 32)), FrameParseError::UnsupportedMacLayout);
    auto mac = header(2, 0, 32);
    mac[0] |= 1;
    reject(capture(mac), FrameParseError::UnsupportedMacLayout);
}

void paddingFcsAndMetadataAreShared()
{
    auto mac = header(2, 8, 26, 0x01);
    const auto expected = mac;
    mac.insert(mac.end(), {0xaa, 0xbb}); // QoS header capture padding.
    mac.insert(mac.end(), {0x11, 0x22, 0x33, 0x44}); // Included FCS.
    Bytes bytes{0, 0, 15, 0, 0x2a, 0, 0, 0, 0x30, 0,
                0x6c, 0x09, 0, 0, 0xd6};
    bytes.insert(bytes.end(), mac.begin(), mac.end());
    const auto frame = recover(bytes);
    check(frame.bytes == expected && frame.capturedBytes == mac.size() &&
          frame.frequencyMhz == 2412 && frame.signalDbm == -42,
          "recovery must normalize indicated padding/FCS and preserve capture metadata");
    reject(captureWithFlags(expected, 0x20), FrameParseError::TruncatedMacFrame);
    reject(captureWithFlags(Bytes{0, 0, 0}, 0x10), FrameParseError::TruncatedMacFrame);
}

void badFcsAndInvalidRadiotapStayRejected()
{
    reject(captureWithFlags(header(2, 0, 25), 0x40), FrameParseError::BadFcs);
    reject({}, FrameParseError::InvalidRadiotap);
    reject(Bytes{0, 0, 9, 0, 0, 0, 0, 0}, FrameParseError::InvalidRadiotap);
    reject(Bytes{0, 0, 8, 0, 0, 0, 0, 0x80}, FrameParseError::InvalidRadiotap);
    reject(Bytes{0, 0, 8, 0, 2, 0, 0, 0}, FrameParseError::InvalidRadiotap);
    reject(capture(Bytes{0x08}), FrameParseError::TruncatedMacFrame);
}

void classificationDoesNotGuessAddresses()
{
    uint8_t type = 99;
    uint8_t subtype = 98;
    for (uint8_t expectedType = 0; expectedType < 4; ++expectedType) {
        const auto bytes = capture(header(expectedType, 6, 2));
        check(captureFrameControl(bytes.data(), bytes.size(), type, subtype) &&
              type == expectedType && subtype == 6,
              "frame-control classification must include unsupported layouts without addresses");
    }
    const auto badFcs = captureWithFlags(header(2, 8, 2), 0x40);
    check(captureFrameControl(badFcs.data(), badFcs.size(), type, subtype) &&
          type == 2 && subtype == 8,
          "bad-FCS capture class should still be visible in capture statistics");
    for (const auto& invalid : std::vector<Bytes>{{}, capture(Bytes{0}),
             capture(Bytes{0x09, 0}), Bytes{0, 0, 8, 0, 2, 0, 0, 0}}) {
        type = 99;
        subtype = 98;
        check(!captureFrameControl(invalid.data(), invalid.size(), type, subtype) &&
              type == 99 && subtype == 98,
              "failed frame-control classification must preserve output values");
    }
}

void strictParsersClearRecoveryFlag()
{
    auto mac = header(2, 0, 25);
    auto bytes = capture(mac);
    auto frame = recover(bytes);
    check(parseFrame(bytes.data(), bytes.size(), frame) && !frame.headerOnly,
          "strict radiotap parsing must replace header-only state");
    frame.headerOnly = true;
    check(parseMacFrame(mac.data(), mac.size(), frame) && !frame.headerOnly,
          "strict normalized-MAC parsing must replace header-only state");
}

} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"all supported management headers", allSupportedManagementHeaders},
        {"malformed management information elements", malformedManagementElements},
        {"truncated and protected management bodies", truncatedAndProtectedManagementBodies},
        {"all supported data header variants", allSupportedDataHeaders},
        {"data payload remains strict", dataPayloadRemainsStrict},
        {"BAR/BA headers independent of bodies", blockAckHeadersWithoutBodies},
        {"control endpoint semantics", controlReceiverAndTransmitterSemantics},
        {"unsupported layouts remain rejected", unsupportedLayoutsAreNotGuessed},
        {"padding FCS and radio metadata", paddingFcsAndMetadataAreShared},
        {"bad FCS and invalid radiotap rejected", badFcsAndInvalidRadiotapStayRejected},
        {"classification without invented addresses", classificationDoesNotGuessAddresses},
        {"strict parsing clears recovery state", strictParsersClearRecoveryFlag},
    };
    size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
        } catch (const std::exception& error) {
            std::cerr << "FAIL " << name << ": " << error.what() << '\n';
            return 1;
        }
    }
    std::cout << passed << " frame header tests passed\n";
    return 0;
}
