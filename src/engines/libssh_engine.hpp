#pragma once

#include "crowbar/native_engines.hpp"

#include <memory>

namespace crowbar::detail {

std::unique_ptr<IAuthEngine> make_libssh_engine(SshEngineOptions options);

}  // namespace crowbar::detail
