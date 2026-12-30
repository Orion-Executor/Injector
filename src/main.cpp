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
#include "protect.h"

namespace
{
std::string target_exe_name() { return OBF("RobloxPlayerBeta.exe"); }
std::string target_dll_name() { return OBF("RobloxPlayerBeta.dll"); }
std::string module_dll_name() { return OBF("Module.dll"); }
struct Rgb
{
    int r;
    int g;
    int b;
};

bool g_console = false;
bool g_color = false;
bool g_pause = true;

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
    SetConsoleTitleA(orion::random_title().c_str());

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
    const std::string word = OBF("ORION");
    const Rgb from{ 176, 138, 255 };
    const Rgb to{ 104, 190, 255 };
    const int n = static_cast<int>(word.size());

    printf("\n  ");
    for (int i = 0; i < n; ++i)
    {
        if (g_color)
        {
            const float t = n > 1 ? i / static_cast<float>(n - 1) : 0.0f;
            const int r = static_cast<int>(from.r + (to.r - from.r) * t);
            const int g = static_cast<int>(from.g + (to.g - from.g) * t);
            const int b = static_cast<int>(from.b + (to.b - from.b) * t);
            printf("\x1b[1m\x1b[38;2;%d;%d;%dm%c%s", r, g, b, word[i], P.reset);
            if (i + 1 < n)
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
    if (!g_console || !g_pause)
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

namespace {
bool EnableDebugPrivilege()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid))
    {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr)!=0 && GetLastError()==ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}
}

InjectionResult run_injection(DWORD pid, const std::string& module_dll, const LogCallback& log, bool do_guard = true)
{
    auto emit = [&](const std::string& line)
    {
        if (log)
            log(line);
    };

    InjectionResult result{};

    if (!orion::init_protection())
    {
        result.error = "Initialization failed";
        return result;
    }

    const std::string target_exe = target_exe_name();
    const std::string target_dll = target_dll_name();

    if (!pid)
        pid = find_process(target_exe.c_str());
    result.pid = pid;
    if (!pid)
    {
        result.error = "Target is not running";
        return result;
    }

    emit("Target: " + target_exe + " (" + std::to_string(pid) + ")");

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
            Sleep(25);
        } while (std::chrono::steady_clock::now() < deadline);
    }
    if (!process)
    {
        result.error = "Could not open target process (run as administrator)";
        return result;
    }

    // The client DLL shows up in the module list a moment after the process
    // starts; wait for it instead of failing the whole injection.
    uintptr_t module = 0;
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
        do
        {
            module = module_base(process, target_dll.c_str());
            if (module)
                break;
            Sleep(20);
        } while (std::chrono::steady_clock::now() < deadline);
    }
    if (!module)
    {
        CloseHandle(process);
        result.error = target_dll + " not found";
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
    orion::wipe_string(result.error);
    CloseHandle(process);
    result.ok = true;
    return result;
}
}


namespace {
bool CanOpenProcess(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) { CloseHandle(h); return true; }
    return false;
}
bool IsElevatedProcess()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof(el);
    bool ok = GetTokenInformation(token, TokenElevation, &el, sz, &sz) && el.TokenIsElevated;
    CloseHandle(token);
    return ok;
}
void RelaunchElevated()
{
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    const wchar_t* cmd = GetCommandLineW();
    const wchar_t* args = cmd;
    if (*args == L'"') { ++args; while (*args && *args != L'"') ++args; if (*args) ++args; }
    else { while (*args && *args != L' ') ++args; }
    while (*args == L' ') ++args;
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = self;
    sei.lpParameters = args;
    sei.nShow = SW_SHOW;
    ShellExecuteExW(&sei);
}
}

int main(int argc, char** argv)
{
    if (argc <= 1 && _isatty(_fileno(stdin)) && _isatty(_fileno(stdout)))
    {
        const std::string default_dll = module_dll_name();
        return run_console_ui(default_dll, [](const std::string& dll, const LogCallback& log)
        {
            return run_injection(0, dll, log, false);
        });
    }

    // Command-line runs (including elevated relaunches from Orion) never wait for a keypress.
    g_pause = argc <= 1;
    EnableDebugPrivilege();
    InitConsole();
    PrintHeader();

    const std::string target_exe = target_exe_name();
    DWORD pid = argc > 1 ? (DWORD)strtoul(argv[1], nullptr, 10) : find_process(target_exe.c_str());
    const std::string default_dll = module_dll_name();
    std::string module_dll = (argc > 2 && argv[2] && argv[2][0]) ? argv[2] : default_dll;

    if (!pid)
        Fail("Target is not running");

    if (!CanOpenProcess(pid) && !IsElevatedProcess())
    {
        RelaunchElevated();
        return 0;
    }
    Row("✓", P.green, "Process", (target_exe + " (" + std::to_string(pid) + ")").c_str());

    InjectionResult result{};
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        result = run_injection(pid, module_dll, nullptr);
        if (result.ok)
            break;
        if (!IsElevatedProcess() && result.error.find("administrator") != std::string::npos)
        {
            RelaunchElevated();
            return 0;
        }
        Sleep(80 + 60 * attempt);
    }
    if (!result.ok)
        Fail(result.error.empty() ? "Injection failed" : result.error.c_str());

    char patch_text[48]{};
    snprintf(patch_text, sizeof(patch_text), "%zu/%zu", result.applied, result.count);
    Row(result.all_patched ? "✓" : "!", result.all_patched ? P.green : P.yellow, "Patches", patch_text);
    if (result.guarded > 0)
        Row("✓", P.green, "Guard", (std::to_string(result.guarded) + " hooked").c_str());
    Row("✓", P.green, "Module", module_dll.c_str());

    Pause();
    return 0;
}
