#include <Windows.h>
#include <conio.h>
#include <io.h>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <chrono>
#include <numeric>
#include <random>
#include <string>
#include <vector>

#include <cstring>
#include "patches.h"
#include "process.h"
#include "memory.h"
#include "shellcode.h"
#include "inject.h"
#include "external.h"
#include "ui.h"
#include "Guard.h"

#define TARGET_EXE "RobloxPlayerBeta.exe"
#define TARGET_DLL "RobloxPlayerBeta.dll"
#define MODULE_DLL "Module.dll"

namespace
{
struct Rgb
{
    int r;
    int g;
    int b;
};

bool g_console = false;
bool g_color = false;

struct Palette
{
    const char* reset = "";
    const char* dim = "";
    const char* green = "";
    const char* red = "";
    const char* yellow = "";
    const char* white = "";
} P;

void InitConsole()
{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    g_console = GetConsoleMode(out, &mode) != 0;
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleA("Orion");

    if (g_console && SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
    {
        g_color = true;
        P.reset = "\x1b[0m";
        P.dim = "\x1b[38;2;112;112;128m";
        P.green = "\x1b[38;2;120;225;165m";
        P.red = "\x1b[38;2;255;120;130m";
        P.yellow = "\x1b[38;2;255;205;120m";
        P.white = "\x1b[38;2;238;238;245m";
    }
}

void PrintHeader()
{
    const char* word = "ORION";
    const Rgb from{ 176, 138, 255 };
    const Rgb to{ 104, 190, 255 };

    printf("\n  ");
    for (int i = 0; i < 5; ++i)
    {
        if (g_color)
        {
            const float t = i / 4.0f;
            const int r = static_cast<int>(from.r + (to.r - from.r) * t);
            const int g = static_cast<int>(from.g + (to.g - from.g) * t);
            const int b = static_cast<int>(from.b + (to.b - from.b) * t);
            printf("\x1b[1m\x1b[38;2;%d;%d;%dm%c%s", r, g, b, word[i], P.reset);
            if (i < 4)
                printf(" ");
        }
        else
        {
            putchar(word[i]);
        }
    }
    printf("\n  %s────────────────────────────%s\n\n", P.dim, P.reset);
}

void Row(const char* mark, const char* mark_color, const char* label, const char* value)
{
    printf("  %s%s%s  %s%-8s%s  %s%s%s\n", mark_color, mark, P.reset, P.dim, label, P.reset, P.white, value, P.reset);
}

void Pause()
{
    if (!g_console)
        return;
    printf("\n  %sPress any key to exit%s", P.dim, P.reset);
    fflush(stdout);
    (void)_getch();
    printf("\n");
}

[[noreturn]] void Fail(const char* message)
{
    Row("✗", P.red, "Error", message);
    Pause();
    exit(1);
}

InjectionResult run_injection(DWORD pid, const std::string& module_dll, const LogCallback& log, bool do_guard = true)
{
    auto emit = [&](const std::string& line)
    {
        if (log)
            log(line);
    };

    InjectionResult result{};

    if (!pid)
        pid = find_process(TARGET_EXE);
    result.pid = pid;
    if (!pid)
    {
        result.error = "Roblox is not running";
        return result;
    }

    emit("Target: RobloxPlayerBeta (" + std::to_string(pid) + ")");

    // The browser launches the client and Hyperion finishes hardening it a
    // moment later; opening before that is rejected. Poll until it opens.
    HANDLE process = nullptr;
    {
        const DWORD accessFull = PROCESS_ALL_ACCESS & ~PROCESS_TERMINATE;
        const DWORD accessMin = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                                PROCESS_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME | SYNCHRONIZE;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(8000);
        do
        {
            process = OpenProcess(accessFull, FALSE, pid);
            if (!process)
                process = OpenProcess(accessMin, FALSE, pid);
            if (process)
                break;
            Sleep(150);
        } while (std::chrono::steady_clock::now() < deadline);
    }
    if (!process)
    {
        result.error = "Could not open Roblox process (run as administrator)";
        return result;
    }

    // The client DLL shows up in the module list a moment after the process
    // starts; wait for it instead of failing the whole injection.
    uintptr_t module = 0;
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
        do
        {
            module = module_base(process, TARGET_DLL);
            if (module)
                break;
            Sleep(100);
        } while (std::chrono::steady_clock::now() < deadline);
    }
    if (!module)
    {
        CloseHandle(process);
        result.error = "RobloxPlayerBeta.dll not found";
        return result;
    }

    if (do_guard)
    {
        emit("Guarding process...");
        try
        {
            result.guarded = yahooishere::hookcevery1(pid, GetCurrentProcessId());
            emit("Guard: " + std::to_string(result.guarded) + " processes hooked");
        }
        catch (const std::exception& e)
        {
            emit(std::string("Guard failed: ") + e.what());
        }
        catch (...)
        {
            emit("Guard failed");
        }
    }

    // block external scanners before touching the game
    emit("Preparing client patches...");
    hook_external_scanners();
    suspend_threads(pid, true);
    remap_section(process, module, ".byfron");

    auto groups = GetPatches();

    std::vector<std::pair<uintptr_t, std::vector<uint8_t>>> patches;
    for (const Patch& group : groups)
    {
        for (uintptr_t rva : group.rvas)
            patches.emplace_back(rva, group.bytes);
    }

    const size_t count = patches.size();

    std::vector<size_t> order(count);
    std::iota(order.begin(), order.end(), 0);
    std::mt19937 rng((unsigned)std::chrono::high_resolution_clock::now().time_since_epoch().count());
    std::shuffle(order.begin(), order.end(), rng);

    size_t applied = 0;
    for (size_t index : order)
    {
        if (write_bytes(process, module + patches[index].first, patches[index].second))
            applied++;
    }

    suspend_threads(pid, false);

    result.applied = applied;
    result.count = count;
    result.all_patched = applied == count;
    {
        char patch_text[48]{};
        snprintf(patch_text, sizeof(patch_text), "%zu/%zu", applied, count);
        emit(std::string("Patches ") + patch_text);
    }

    emit("Injecting " + module_dll + "...");
    if (!inject_dll(process, module_dll))
    {
        CloseHandle(process);
        result.error = std::string("Could not inject ") + module_dll;
        return result;
    }

    emit("Module loaded: " + module_dll);
    CloseHandle(process);
    result.ok = true;
    return result;
}
}

int main(int argc, char** argv)
{
    if (argc <= 1 && _isatty(_fileno(stdin)) && _isatty(_fileno(stdout)))
    {
        return run_console_ui(MODULE_DLL, [](const std::string& dll, const LogCallback& log)
        {
            return run_injection(0, dll, log, false);
        });
    }

    InitConsole();
    PrintHeader();

    DWORD pid = argc > 1 ? (DWORD)strtoul(argv[1], nullptr, 10) : find_process(TARGET_EXE);
    const char* module_dll = (argc > 2 && argv[2] && argv[2][0]) ? argv[2] : MODULE_DLL;

    if (!pid)
        Fail("Roblox is not running");

    Row("✓", P.green, "Process", ("RobloxPlayerBeta (" + std::to_string(pid) + ")").c_str());

    InjectionResult result{};
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        result = run_injection(pid, module_dll, nullptr);
        if (result.ok)
            break;
        Sleep(200 + 150 * attempt);
    }
    if (!result.ok)
        Fail(result.error.empty() ? "Injection failed" : result.error.c_str());

    char patch_text[48]{};
    snprintf(patch_text, sizeof(patch_text), "%zu/%zu", result.applied, result.count);
    Row(result.all_patched ? "✓" : "!", result.all_patched ? P.green : P.yellow, "Patches", patch_text);
    if (result.guarded > 0)
        Row("✓", P.green, "Guard", (std::to_string(result.guarded) + " hooked").c_str());
    Row("✓", P.green, "Module", module_dll);

    Pause();
    return 0;
}
