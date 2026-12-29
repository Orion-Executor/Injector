#pragma once

// Native NT entry points used by the injector are resolved at runtime by
// protect.cpp instead of being linked through ntdll.lib, so keep this header
// as a thin shim over the protection layer.
#include "protect.h"
