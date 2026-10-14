#include <FrameParser.hpp>

#include <algorithm>
#include <array>
#include <utility>

namespace {

uint16_t readLe16(const uint8_t* bytes)
{
    return static_cast<uint16_t>(bytes[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(bytes[1]) << 8);
}

uint32_t readLe32(const uint8_t* bytes)
{
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
}

struct MacLayout {
    size_t headerLength = 0;
    size_t minimumBody = 0;
    bool hasTransmitter = false;
    bool informationElements = false;
};

// Determines the MAC header boundary before removing capture padding.
FrameParseError macLayout(const uint8_t* bytes, size_t length, MacLayout& layout,
                          bool headerOnly = false)
{
    if (!bytes || length < 2)
        return FrameParseError::TruncatedMacFrame;
    if ((bytes[0] & 0x03) != 0)
        return FrameParseError::UnsupportedMacLayout;

    const uint8_t type = (bytes[0] >> 2) & 0x03;
    const uint8_t subtype = bytes[0] >> 4;
    if (type == static_cast<uint8_t>(FrameType::Management)) {
        if ((bytes[1] & 0x03) != 0)
            return FrameParseError::MalformedMacFrame;
        if (length < 24)
            return FrameParseError::TruncatedMacFrame;
        layout.headerLength = 24 + ((bytes[1] & 0x80) ? 4 : 0);
        layout.hasTransmitter = true;
        switch (subtype) {
        case 0: layout.minimumBody = 4; layout.informationElements = true; break;
        case 1: layout.minimumBody = 6; layout.informationElements = true; break;
        case 2: layout.minimumBody = 10; layout.informationElements = true; break;
        case 3: layout.minimumBody = 6; layout.informationElements = true; break;
        case 4: layout.informationElements = true; break;
        case 5: layout.minimumBody = 12; layout.informationElements = true; break;
        case 6: layout.minimumBody = 2; layout.informationElements = true; break;
        case 8: layout.minimumBody = 12; layout.informationElements = true; break;
        case 9: break; // ATIM has no fixed body.
        case 10: case 12: layout.minimumBody = 2; break;
        case 11: layout.minimumBody = 6; break;
        case 13: case 14: layout.minimumBody = 2; break;
        default: return FrameParseError::UnsupportedMacLayout;
        }

        // Later fragments and encrypted bodies cannot be interpreted as the
        // original fixed fields or a complete information-element stream.
        if ((readLe16(bytes + 22) & 0x000f) != 0) {
            layout.minimumBody = 1;
            layout.informationElements = false;
        }
        if (bytes[1] & (0x04 | 0x40))
            layout.informationElements = false;
    } else if (type == static_cast<uint8_t>(FrameType::Data)) {
        if (subtype == static_cast<uint8_t>(DataSubtype::Reserved13))
            return FrameParseError::UnsupportedMacLayout;
        const bool fourAddresses = (bytes[1] & 0x03) == 0x03;
        const bool qos = (subtype & 0x08) != 0;
        layout.headerLength = 24 + (fourAddresses ? 6 : 0) + (qos ? 2 : 0);
        if (qos && (bytes[1] & 0x80))
            layout.headerLength += 4;
        layout.hasTransmitter = true;
        // Bit 2 distinguishes data-bearing subtypes from null/CF-only ones.
        layout.minimumBody = (subtype & 0x04) ? 0 : 1;
    } else if (type == static_cast<uint8_t>(FrameType::Control)) {
        if (length < 10)
            return FrameParseError::TruncatedMacFrame;
        switch (subtype) {
        case 8: case 9: {
            layout.headerLength = 16;
            layout.hasTransmitter = true;
            if (headerOnly)
                break;
            // Legacy/basic, compressed and multi-TID block acknowledgments.
            // Newer control variants need their own layouts and are rejected.
            if (length < 18)
                return FrameParseError::TruncatedMacFrame;
            const uint16_t control = readLe16(bytes + 16);
            if (control & 0x0ff8)
                return FrameParseError::UnsupportedMacLayout;
            const bool multiTid = (control & 0x0002) != 0;
            const bool compressed = (control & 0x0004) != 0;
            if (multiTid && !compressed)
                return FrameParseError::MalformedMacFrame;
            const size_t tidCount = ((control >> 12) & 0x0f) + 1;
            if (subtype == 8)
                layout.minimumBody = multiTid ? 2 + tidCount * 4 : 4;
            else
                layout.minimumBody = multiTid ? 2 + tidCount * 12
                                              : 4 + (compressed ? 8 : 128);
            break;
        }
        case 10: case 11:
            layout.headerLength = 16;
            layout.hasTransmitter = true;
            break;
        case 12: case 13:
            layout.headerLength = 10;
            break;
        case 14: case 15:
            layout.headerLength = 16;
            // Address 2 is a BSSID in CF-End, not a transmitter field.
            break;
        default:
            // Control extensions/wrappers and newer control formats do not
            // share a reliably interpretable ordinary RA/TA layout.
            return FrameParseError::UnsupportedMacLayout;
        }
    } else {
        // DMG/S1G extension formats and protocol-version-1 layouts differ.
        return FrameParseError::UnsupportedMacLayout;
    }
    return length >= layout.headerLength ? FrameParseError::None
                                         : FrameParseError::TruncatedMacFrame;
}

bool validInformationElements(const uint8_t* bytes, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        if (length - offset < 2)
            return false;
        const size_t elementLength = bytes[offset + 1];
        if (elementLength > length - offset - 2)
            return false;
        // The SSID's protocol limit is 32 bytes. Other element contents are
        // left to their consumers, after this structural bounds check.
        if (bytes[offset] == 0 && elementLength > 32)
            return false;
        offset += 2 + elementLength;
    }
    return true;
}

FrameParseError populateMacFrame(const uint8_t* bytes, size_t length, Frame& result,
                                bool headerOnly = false)
{
    MacLayout layout;
    const FrameParseError layoutError = macLayout(bytes, length, layout, headerOnly);
    if (layoutError != FrameParseError::None)
        return layoutError;
    if (!headerOnly && length - layout.headerLength < layout.minimumBody)
        return FrameParseError::TruncatedMacFrame;
    if (!headerOnly && layout.informationElements &&
        !validInformationElements(bytes + layout.headerLength + layout.minimumBody,
                                  length - layout.headerLength - layout.minimumBody))
        return FrameParseError::MalformedInformationElements;
    result.type = (bytes[0] >> 2) & 0x03;
    result.subtype = bytes[0] >> 4;
    std::copy_n(bytes + 4, result.receiver.size(), result.receiver.begin());
    result.hasTransmitter = layout.hasTransmitter;
    if (result.hasTransmitter)
        std::copy_n(bytes + 10, result.transmitter.size(), result.transmitter.begin());
    result.bytes.assign(bytes, bytes + length);
    result.headerOnly = headerOnly;
    return FrameParseError::None;
}

} // namespace

const char* frameParseErrorName(FrameParseError error)
{
    switch (error) {
    case FrameParseError::None: return "none";
    case FrameParseError::InvalidRadiotap: return "invalid radiotap";
    case FrameParseError::BadFcs: return "bad FCS";
    case FrameParseError::UnsupportedMacLayout: return "unsupported MAC layout";
    case FrameParseError::TruncatedMacFrame: return "truncated MAC frame";
    case FrameParseError::MalformedMacFrame: return "malformed MAC frame";
    case FrameParseError::MalformedInformationElements: return "malformed information elements";
    }
    return "unknown parse error";
}

bool parseMacFrame(const uint8_t* buffer, size_t length, Frame& frame,
                   FrameParseError* error)
{
    Frame result;
    const FrameParseError parseError = populateMacFrame(buffer, length, result);
    if (error)
        *error = parseError;
    if (parseError != FrameParseError::None)
        return false;
    result.capturedBytes = length;
    frame = std::move(result);
    return true;
}

namespace {

struct CapturePayload {
    const uint8_t* mac = nullptr;
    size_t length = 0;
    size_t capturedLength = 0;
    uint8_t flags = 0;
};

// Shared capture-envelope validation keeps strict parsing, header recovery,
// and classification consistent about radiotap bounds and indicated FCS.
bool decodeCapture(const uint8_t* buffer, size_t length, Frame& metadata,
                   CapturePayload& payload, FrameParseError* error,
                   bool requireGoodFcs)
{
    const auto fail = [error](FrameParseError reason) {
        if (error)
            *error = reason;
        return false;
    };
    if (!buffer || length < 8 || buffer[0] != 0)
        return fail(FrameParseError::InvalidRadiotap);
    const size_t radiotapLength = readLe16(buffer + 2);
    if (radiotapLength < 8 || radiotapLength > length)
        return fail(FrameParseError::InvalidRadiotap);

    // All extended presence words precede the arguments. Each read is bounded
    // by radiotapLength, including an unterminated extension chain.
    const uint32_t firstPresent = readLe32(buffer + 4);
    uint32_t present = firstPresent;
    size_t offset = 8;
    while (present & 0x80000000u) {
        if (radiotapLength - offset < 4)
            return fail(FrameParseError::InvalidRadiotap);
        present = readLe32(buffer + offset);
        offset += 4;
    }

    uint8_t flags = 0;
    constexpr std::array<size_t, 6> fieldAlignments{8, 1, 1, 2, 2, 1};
    constexpr std::array<size_t, 6> fieldSizes{8, 1, 1, 4, 2, 1};
    for (size_t index = 0; index < fieldSizes.size(); ++index) {
        if (!(firstPresent & (uint32_t{1} << index)))
            continue;
        const size_t alignment = fieldAlignments[index];
        offset = (offset + alignment - 1) & ~(alignment - 1);
        if (offset > radiotapLength || fieldSizes[index] > radiotapLength - offset)
            return fail(FrameParseError::InvalidRadiotap);
        if (index == 1)
            flags = buffer[offset];
        else if (index == 3)
            metadata.frequencyMhz = readLe16(buffer + offset);
        else if (index == 5) {
            // Decode signed octets without an implementation-defined unsigned
            // to signed narrowing conversion.
            const int value = buffer[offset];
            metadata.signalDbm = static_cast<int8_t>(value < 128 ? value : value - 256);
        }
        offset += fieldSizes[index];
    }
    if (requireGoodFcs && (flags & 0x40))
        return fail(FrameParseError::BadFcs);

    const uint8_t* mac = buffer + radiotapLength;
    const size_t capturedLength = length - radiotapLength;
    size_t macLength = capturedLength;
    if (flags & 0x10) {
        if (macLength < 4)
            return fail(FrameParseError::TruncatedMacFrame);
        macLength -= 4;
    }

    payload.mac = mac;
    payload.length = macLength;
    payload.capturedLength = capturedLength;
    payload.flags = flags;
    return true;
}

bool parseCapture(const uint8_t* buffer, size_t length, Frame& frame,
                  FrameParseError* error, bool headerOnly)
{
    const auto fail = [error](FrameParseError reason) {
        if (error)
            *error = reason;
        return false;
    };
    Frame result;
    CapturePayload payload;
    if (!decodeCapture(buffer, length, result, payload, error, true))
        return false;
    const uint8_t* mac = payload.mac;
    const size_t macLength = payload.length;

    MacLayout layout;
    const FrameParseError layoutError = macLayout(mac, macLength, layout, headerOnly);
    if (layoutError != FrameParseError::None)
        return fail(layoutError);
    // DATAPAD applies only to the MAC data header boundary, not arbitrary
    // management bodies or the control layout.
    const bool paddedData = (payload.flags & 0x20) &&
                            ((mac[0] >> 2) & 0x03) == static_cast<uint8_t>(FrameType::Data);
    const size_t padding = paddedData ? ((4 - layout.headerLength % 4) % 4) : 0;
    if (padding > macLength - layout.headerLength)
        return fail(FrameParseError::TruncatedMacFrame);
    FrameParseError parseError = FrameParseError::None;
    if (padding) {
        std::vector<uint8_t> normalized(mac, mac + layout.headerLength);
        normalized.insert(normalized.end(), mac + layout.headerLength + padding,
                          mac + macLength);
        parseError = populateMacFrame(normalized.data(), normalized.size(), result, headerOnly);
    } else {
        parseError = populateMacFrame(mac, macLength, result, headerOnly);
    }
    if (parseError != FrameParseError::None)
        return fail(parseError);
    result.capturedBytes = payload.capturedLength;
    frame = std::move(result);
    if (error)
        *error = FrameParseError::None;
    return true;
}

} // namespace

bool parseFrame(const uint8_t* buffer, size_t length, Frame& frame,
                FrameParseError* error)
{
    return parseCapture(buffer, length, frame, error, false);
}

bool parseCaptureHeader(const uint8_t* buffer, size_t length, Frame& frame,
                        FrameParseError* error)
{
    return parseCapture(buffer, length, frame, error, true);
}

bool captureFrameControl(const uint8_t* buffer, size_t length,
                         uint8_t& type, uint8_t& subtype)
{
    Frame metadata;
    CapturePayload payload;
    if (!decodeCapture(buffer, length, metadata, payload, nullptr, false) ||
        payload.length < 2 || (payload.mac[0] & 0x03) != 0)
        return false;
    type = (payload.mac[0] >> 2) & 0x03;
    subtype = payload.mac[0] >> 4;
    return true;
}
