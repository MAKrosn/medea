#pragma once

#include <NetworkMapModule.hpp>

#include <cstddef>
#include <string>
#include <vector>

// Pure text rendering keeps captured observations testable without a terminal
// or wireless hardware.
std::string renderNetworkMap(const NetworkSnapshot& snapshot, NetworkTimePoint now,
                             const std::string& ifname,
                             const std::string& captureStatus, bool hopping,
                             const std::string& idFilter = {});

struct StatisticsScreenOptions {
    size_t columns = 0;
    size_t rows = 0;
    size_t page = 0;
    std::vector<std::string> recentFrames;
    std::string idFilter;
    bool editingIdFilter = false;
    bool showGraph = false;
};

// Dimensions select a compact, paginated screen that cannot wrap or scroll.
// Without dimensions, retain the full report. Every refresh clears the screen
// and scrollback, including redirected output.
std::string renderStatisticsScreen(const NetworkSnapshot& snapshot, NetworkTimePoint now,
                                   const std::string& ifname,
                                   const std::string& captureStatus, bool hopping,
                                   const StatisticsScreenOptions& options = {});

// One newline-delimited counter sample for the graphical viewer.
std::string renderGraphSample(const NetworkSnapshot& snapshot, NetworkTimePoint now);
