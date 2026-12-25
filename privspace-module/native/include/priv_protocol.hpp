#pragma once

#include <stdint.h>

namespace priv {

constexpr uint32_t kCfgMagic = 0x50525631u; // "PRV1"
constexpr uint32_t kCfgVersion = 1u;

constexpr uint32_t kFlagCloakHome = 1u << 0;
constexpr uint32_t kFlagCloakResolver = 1u << 1;
constexpr uint32_t kFlagCloakInstaller = 1u << 2;
constexpr uint32_t kFlagVolChord = 1u << 3;
constexpr uint32_t kFlagLockScreenOff = 1u << 4;
constexpr uint32_t kFlagCloakSystemUI = 1u << 5;
constexpr uint32_t kFlagCloakSecCenter = 1u << 6;

struct alignas(8) CompanionConfig {
    uint32_t magic;
    uint32_t version;
    int32_t hidden_uid;
    uint32_t flags;
};

static_assert(sizeof(CompanionConfig) == 16, "CompanionConfig size mismatch");

} // namespace priv
