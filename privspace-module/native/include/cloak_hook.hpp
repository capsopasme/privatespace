#pragma once

#include "priv_protocol.hpp"
#include "zygisk.hpp"

#include <jni.h>

namespace priv {

bool install_cloak_hook(zygisk::Api* api, JNIEnv* env, const CompanionConfig& cfg);

} // namespace priv
