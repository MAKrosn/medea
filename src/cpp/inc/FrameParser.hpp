#pragma once

#include <cstddef>
#include <cstdint>

#include <Frame.hpp>

// Parse a radiotap capture into a normalized, version-0 802.11 MAC frame.
// Captures marked bad-FCS and unsupported MAC layouts are rejected. bytes
// excludes radiotap, indicated FCS, and indicated data-header padding.
// Only early radiotap fields (TSFT through antenna signal) are decoded.
// A failed parse leaves frame unchanged.
bool parseFrame(const uint8_t* buffer, size_t length, Frame& frame);

// Parse MAC bytes without radiotap, capture padding, or an included FCS.
// Intended for offline consumers/tests using already-normalized frames.
bool parseMacFrame(const uint8_t* buffer, size_t length, Frame& frame);
