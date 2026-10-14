#pragma once

#include <cstdint>
#include <cstddef>
#include <array>
#include <optional>
#include <vector>

enum class FrameType : uint8_t {
    Management = 0,
    Control = 1,
    Data = 2,
    Extension = 3,
};

enum class ManagementSubtype : uint8_t {
    AssociationRequest = 0,
    AssociationResponse = 1,
    ReassociationRequest = 2,
    ReassociationResponse = 3,
    ProbeRequest = 4,
    ProbeResponse = 5,
    TimingAdvertisement = 6,
    Reserved7 = 7,
    Beacon = 8,
    AnnouncementTrafficIndication = 9,
    Disassociation = 10,
    Authentication = 11,
    Deauthentication = 12,
    Action = 13,
    ActionNoAck = 14,
    Reserved15 = 15,
};

enum class ControlSubtype : uint8_t {
    Reserved0 = 0,
    Reserved1 = 1,
    Reserved2 = 2,
    Reserved3 = 3,
    Reserved4 = 4,
    Reserved5 = 5,
    ControlExtension = 6,
    ControlWrapper = 7,
    BlockAckRequest = 8,
    BlockAck = 9,
    PowerSavePoll = 10,
    RequestToSend = 11,
    ClearToSend = 12,
    Acknowledgment = 13,
    ContentionFreeEnd = 14,
    ContentionFreeEndAck = 15,
};

enum class DataSubtype : uint8_t {
    Data = 0,
    DataContentionFreeAck = 1,
    DataContentionFreePoll = 2,
    DataContentionFreeAckPoll = 3,
    Null = 4,
    ContentionFreeAck = 5,
    ContentionFreePoll = 6,
    ContentionFreeAckPoll = 7,
    QosData = 8,
    QosDataContentionFreeAck = 9,
    QosDataContentionFreePoll = 10,
    QosDataContentionFreeAckPoll = 11,
    QosNull = 12,
    Reserved13 = 13,
    QosContentionFreePoll = 14,
    QosContentionFreeAckPoll = 15,
};

enum class ExtensionSubtype : uint8_t {
    Subtype0 = 0,
    Subtype1 = 1,
    Subtype2 = 2,
    Subtype3 = 3,
    Subtype4 = 4,
    Subtype5 = 5,
    Subtype6 = 6,
    Subtype7 = 7,
    Subtype8 = 8,
    Subtype9 = 9,
    Subtype10 = 10,
    Subtype11 = 11,
    Subtype12 = 12,
    Subtype13 = 13,
    Subtype14 = 14,
    Subtype15 = 15,
};

// Multi-octet fields are byte arrays so their wire representation is
// independent of host endianness. Variable-length bodies follow these prefixes.
struct ManagementHeader {
    std::array<uint8_t, 2> frameControl{};
    std::array<uint8_t, 2> duration{};
    std::array<uint8_t, 6> receiver{};
    std::array<uint8_t, 6> transmitter{};
    std::array<uint8_t, 6> bssid{};
    std::array<uint8_t, 2> sequenceControl{};
};

struct AssociationRequestFrame {
    ManagementHeader header{};
    std::array<uint8_t, 2> capabilityInformation{};
    std::array<uint8_t, 2> listenInterval{};
};

struct AssociationResponseFrame {
    ManagementHeader header{};
    std::array<uint8_t, 2> capabilityInformation{};
    std::array<uint8_t, 2> statusCode{};
    std::array<uint8_t, 2> associationId{};
};

struct ReassociationRequestFrame {
    ManagementHeader header{};
    std::array<uint8_t, 2> capabilityInformation{};
    std::array<uint8_t, 2> listenInterval{};
    std::array<uint8_t, 6> currentAccessPoint{};
};

struct ReassociationResponseFrame {
    ManagementHeader header{};
    std::array<uint8_t, 2> capabilityInformation{};
    std::array<uint8_t, 2> statusCode{};
    std::array<uint8_t, 2> associationId{};
};

struct ProbeRequestFrame { ManagementHeader header{}; };

struct ProbeResponseFrame {
    ManagementHeader header{};
    std::array<uint8_t, 8> timestamp{};
    std::array<uint8_t, 2> beaconInterval{};
    std::array<uint8_t, 2> capabilityInformation{};
};

struct TimingAdvertisementFrame { ManagementHeader header{}; };
struct ReservedManagement7Frame { ManagementHeader header{}; };
struct BeaconFrame {
    ManagementHeader header{};
    std::array<uint8_t, 8> timestamp{};
    std::array<uint8_t, 2> beaconInterval{};
    std::array<uint8_t, 2> capabilityInformation{};
};
struct AnnouncementTrafficIndicationFrame { ManagementHeader header{}; };

struct DisassociationFrame {
    ManagementHeader header{};
    std::array<uint8_t, 2> reasonCode{};
};

struct AuthenticationFrame {
    ManagementHeader header{};
    std::array<uint8_t, 2> authenticationAlgorithm{};
    std::array<uint8_t, 2> authenticationTransaction{};
    std::array<uint8_t, 2> statusCode{};
};

struct DeauthenticationFrame {
    ManagementHeader header{};
    std::array<uint8_t, 2> reasonCode{};
};

struct ActionFrame {
    ManagementHeader header{};
    uint8_t category = 0;
    uint8_t action = 0;
};

struct ActionNoAckFrame {
    ManagementHeader header{};
    uint8_t category = 0;
    uint8_t action = 0;
};

struct ReservedManagement15Frame { ManagementHeader header{}; };

struct ControlHeader {
    std::array<uint8_t, 2> frameControl{};
    std::array<uint8_t, 2> duration{};
    std::array<uint8_t, 6> receiver{};
};

struct ReservedControl0Frame { ControlHeader header{}; };
struct ReservedControl1Frame { ControlHeader header{}; };
struct ReservedControl2Frame { ControlHeader header{}; };
struct ReservedControl3Frame { ControlHeader header{}; };
struct ReservedControl4Frame { ControlHeader header{}; };
struct ReservedControl5Frame { ControlHeader header{}; };
struct ControlExtensionFrame { ControlHeader header{}; };

struct ControlWrapperFrame {
    ControlHeader header{};
    std::array<uint8_t, 4> highThroughputControl{};
    std::array<uint8_t, 2> carriedFrameControl{};
};

struct BlockAckRequestFrame {
    ControlHeader header{};
    std::array<uint8_t, 6> transmitter{};
    std::array<uint8_t, 2> blockAckControl{};
    std::array<uint8_t, 2> startingSequenceControl{};
};

struct BlockAckFrame {
    ControlHeader header{};
    std::array<uint8_t, 6> transmitter{};
    std::array<uint8_t, 2> blockAckControl{};
    std::array<uint8_t, 2> startingSequenceControl{};
};

struct PowerSavePollFrame {
    std::array<uint8_t, 2> frameControl{};
    std::array<uint8_t, 2> associationId{};
    std::array<uint8_t, 6> bssid{};
    std::array<uint8_t, 6> transmitter{};
};

struct RequestToSendFrame {
    ControlHeader header{};
    std::array<uint8_t, 6> transmitter{};
};

struct ClearToSendFrame { ControlHeader header{}; };
struct AcknowledgmentFrame { ControlHeader header{}; };

struct ContentionFreeEndFrame {
    ControlHeader header{};
    std::array<uint8_t, 6> bssid{};
};

struct ContentionFreeEndAckFrame {
    ControlHeader header{};
    std::array<uint8_t, 6> bssid{};
};

struct DataHeader {
    std::array<uint8_t, 2> frameControl{};
    std::array<uint8_t, 2> duration{};
    std::array<uint8_t, 6> receiver{};
    std::array<uint8_t, 6> transmitter{};
    std::array<uint8_t, 6> address3{};
    std::array<uint8_t, 2> sequenceControl{};
};

struct QosDataHeader {
    DataHeader header{};
    std::array<uint8_t, 2> qosControl{};
};

struct DataFrame { DataHeader header{}; };
struct DataContentionFreeAckFrame { DataHeader header{}; };
struct DataContentionFreePollFrame { DataHeader header{}; };
struct DataContentionFreeAckPollFrame { DataHeader header{}; };
struct NullFrame { DataHeader header{}; };
struct ContentionFreeAckFrame { DataHeader header{}; };
struct ContentionFreePollFrame { DataHeader header{}; };
struct ContentionFreeAckPollFrame { DataHeader header{}; };
struct QosDataFrame { QosDataHeader header{}; };
struct QosDataContentionFreeAckFrame { QosDataHeader header{}; };
struct QosDataContentionFreePollFrame { QosDataHeader header{}; };
struct QosDataContentionFreeAckPollFrame { QosDataHeader header{}; };
struct QosNullFrame { QosDataHeader header{}; };
struct ReservedData13Frame { QosDataHeader header{}; };
struct QosContentionFreePollFrame { QosDataHeader header{}; };
struct QosContentionFreeAckPollFrame { QosDataHeader header{}; };

struct ExtensionFrameHeader {
    std::array<uint8_t, 2> frameControl{};
};

struct ExtensionSubtype0Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype1Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype2Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype3Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype4Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype5Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype6Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype7Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype8Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype9Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype10Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype11Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype12Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype13Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype14Frame { ExtensionFrameHeader header{}; };
struct ExtensionSubtype15Frame { ExtensionFrameHeader header{}; };

static_assert(sizeof(ManagementHeader) == 24);
static_assert(sizeof(AssociationRequestFrame) == 28);
static_assert(sizeof(ProbeResponseFrame) == 36);
static_assert(sizeof(ControlHeader) == 10);
static_assert(sizeof(RequestToSendFrame) == 16);
static_assert(sizeof(DataHeader) == 24);
static_assert(sizeof(QosDataHeader) == 26);

struct Frame {
    uint8_t type = 0;
    uint8_t subtype = 0;
    std::array<uint8_t, 6> receiver{};
    bool hasTransmitter = false;
    std::array<uint8_t, 6> transmitter{};
    std::vector<uint8_t> bytes;
    std::optional<uint16_t> frequencyMhz;
    std::optional<int8_t> signalDbm;
    // Original captured MAC bytes, including radiotap-indicated FCS/padding.
    size_t capturedBytes = 0;
    // Only the known MAC header was decoded; body fields must not be consumed.
    bool headerOnly = false;
};
