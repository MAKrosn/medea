#pragma once

#include <cstddef>
#include <cstdint>

#include <Frame.hpp>

enum class FrameParseError {
    None,
    InvalidRadiotap,
    BadFcs,
    UnsupportedMacLayout,
    TruncatedMacFrame,
    MalformedMacFrame,
    MalformedInformationElements
};

const char* frameParseErrorName(FrameParseError error);

// Parse a radiotap capture into a normalized, version-0 802.11 MAC frame.
// Captures marked bad-FCS and unsupported MAC layouts are rejected. bytes
// excludes radiotap, indicated FCS, and indicated data-header padding.
// Only early radiotap fields (TSFT through antenna signal) are decoded.
// A failed parse leaves frame unchanged. If supplied, error is assigned on
// every call, including None after a successful parse.
bool parseFrame(const uint8_t* buffer, size_t length, Frame& frame,
                FrameParseError* error = nullptr);

// Recover the complete MAC header of a known version-0 layout independently of
// payload validation. Radiotap, indicated FCS/padding, and the entire known MAC
// header must still be valid. Sets headerOnly so consumers do not interpret body
// fields. Unsupported layouts and bad-FCS captures remain rejected. A failed
// parse leaves frame unchanged; error is assigned on every call.
bool parseCaptureHeader(const uint8_t* buffer, size_t length, Frame& frame,
                        FrameParseError* error = nullptr);

// Read only the frame class from a structurally valid radiotap capture with two
// version-0 MAC frame-control bytes. Bad-FCS captures can be classified, but no
// addresses are extracted. Failure leaves both output values unchanged.
bool captureFrameControl(const uint8_t* buffer, size_t length,
                         uint8_t& type, uint8_t& subtype);

// Parse MAC bytes without radiotap, capture padding, or an included FCS.
// Intended for offline consumers/tests using already-normalized frames.
bool parseMacFrame(const uint8_t* buffer, size_t length, Frame& frame,
                   FrameParseError* error = nullptr);
