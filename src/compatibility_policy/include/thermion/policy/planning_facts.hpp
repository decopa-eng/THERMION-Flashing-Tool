#pragma once
// M09 descriptive planning inputs only. These are NOT permits or evidence receipts.
// P02-05 will implement the separate opaque authorization boundary.
#include <cstdint>
namespace thermion::policy {
enum class Observation : std::uint8_t { unknown, no, yes };
struct PlanningFacts {
    Observation catalog_match{}, complete_snapshot{}, fixed_erase_footprint{},
        full_block_rewrite{}, full_readback{};
    std::uint32_t erase_bytes{};
};
}
