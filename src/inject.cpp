#include "inject.h"
#include "protect.h"

#include <filesystem>
#include <cstring>

#include "process.h"
#include "section_loader.h"
#include "shellcode.h"
#include "thread_pool.h"

// fake address in the stub we swap it for the real one
#define CONTEXT_SENTINEL 0x1000000000ull

// stop the compiler touching this we copy the bytes
#pragma optimize("", off)
__declspec(noinline) static void loader_stub()
{
    auto* ctx = (inject_context*)CONTEXT_SENTINEL;
    ctx->load_library(ctx->dll_path);
}
#pragma optimize("", on)

static void invoke_attach(HANDLE process, uintptr_t loaded_module)
{
    // Module.dll starts its main thread from the exported orion_emu_attach,
    // which the emulator normally calls after LoadLibrary. When we inject
    // directly, invoke it with a null emulator API table so the main thread
    // starts and the emulator bridge stays optional.
    std::string attach_name = OBF("orion_emu_attach");
    const uintptr_t attach_export = remote_export(process, loaded_module, attach_name.c_str());
    orion::wipe_string(attach_name);
    if (!attach_export)
        return;

    // xor ecx, ecx / mov rax, imm64 / jmp rax  (call attach(nullptr) as a tail call)
    uint8_t stub[14] = { 0x31, 0xC9, 0x48, 0xB8 };
    memcpy(stub + 4, &attach_export, sizeof(attach_export));
    stub[12] = 0xFF;
    stub[13] = 0xE0;

    uintptr_t remote_stub = (uintptr_t)VirtualAllocEx(process, nullptr, sizeof(stub),
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    if (remote_stub && WriteProcessMemory(process, (PVOID)remote_stub, stub, sizeof(stub), nullptr)) {
        run_in_thread_pool(process, (PVOID)remote_stub);
    }
}

// put our stuff in the game copy the stub fix the address run it
bool inject_dll(HANDLE process, const std::string& dll_name)
{
    std::error_code error;
    auto path = std::filesystem::current_path(error) / dll_name;

    if (error || !std::filesystem::exists(path))
        return false;

    std::string full = path.string();

    uintptr_t mapped_base = 0;
    if (inject_dll_section(process, full, &mapped_base)) {
        invoke_attach(process, mapped_base);
        return true;
    }

    inject_context ctx{};
    if (full.size() >= sizeof(ctx.dll_path))
        return false;

    strcpy_s(ctx.dll_path, full.c_str());

    uintptr_t remote_ctx = (uintptr_t)VirtualAllocEx(process, nullptr, sizeof(inject_context),
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!remote_ctx)
        return false;

    std::string kernel32_name = OBF("kernel32.dll");
    uintptr_t kernel32 = module_base(process, kernel32_name.c_str());
    orion::wipe_string(kernel32_name);
    if (!kernel32)
        return false;

    std::string load_library_name = OBF("LoadLibraryA");
    ctx.load_library = (decltype(&LoadLibraryA))remote_export(process, kernel32, load_library_name.c_str()); // cool loadlbirary
    orion::wipe_string(load_library_name);
    if (!ctx.load_library)
        return false;

    if (!WriteProcessMemory(process, (PVOID)remote_ctx, &ctx, sizeof(ctx), nullptr))
        return false;

    auto code = copy_function((uintptr_t)loader_stub);

    // if the copy too short it broke and we jump into nothing
    if (code.size() < 16)
        return false;

    rebase_pointer(code, CONTEXT_SENTINEL, remote_ctx);

    uintptr_t remote_code = (uintptr_t)VirtualAllocEx(process, nullptr, code.size(),
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    if (!remote_code)
        return false;

    if (!WriteProcessMemory(process, (PVOID)remote_code, code.data(), code.size(), nullptr))
        return false;

    if (!run_in_thread_pool(process, (PVOID)remote_code))
        return false;

    // wait for the dll to show up 10 sec is plenty ig idk
    uintptr_t loaded_module = 0;
    for (int i = 0; i < 10000; i++) {
        loaded_module = module_base(process, dll_name.c_str());
        if (loaded_module)
            break;

        Sleep(1);
    }

    if (!loaded_module)
        return false;

    invoke_attach(process, loaded_module);

    return true;
}
