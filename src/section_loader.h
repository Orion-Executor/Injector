#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>

// Map a DLL into the target with the NT section APIs (no LoadLibrary call)
// and run its relocations, imports, TLS setup and entry point.
bool inject_dll_section(HANDLE process, const std::string& full_path, uintptr_t* out_base);
