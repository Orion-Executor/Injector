#pragma once

#include <Windows.h>

#include <cstddef>
#include <functional>
#include <string>

struct InjectionResult
{
    bool ok = false;
    bool all_patched = false;
    std::size_t applied = 0;
    std::size_t count = 0;
    int guarded = 0;
    DWORD pid = 0;
    std::string error;
};

using LogCallback = std::function<void(const std::string&)>;
using InjectFn = std::function<InjectionResult(const std::string& dll, const LogCallback& log)>;

int run_console_ui(const std::string& default_dll, const InjectFn& inject);
