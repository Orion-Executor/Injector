#define ORION_PROTECT_NO_MACROS
#include "protect.h"

#include <cstdio>
#include <cstring>

namespace orion {
namespace {

constexpr uint32_t kKernel32 = fnv1a("kernel32.dll");
constexpr uint32_t kKernelBase = fnv1a("kernelbase.dll");
constexpr uint32_t kNtdll = fnv1a("ntdll.dll");
constexpr uint32_t kAdvapi32 = fnv1a("advapi32.dll");

inline uint8_t* peb_ptr()
{
    return reinterpret_cast<uint8_t*>(__readgsqword(0x60));
}

inline uintptr_t peb_image_base()
{
    auto* peb = peb_ptr();
    return peb ? *reinterpret_cast<uintptr_t*>(peb + 0x10) : 0;
}

uint32_t hash_ascii_lower(const char* s)
{
    uint32_t h = 2166136261u;
    while (*s) {
        uint8_t c = static_cast<uint8_t>(*s++);
        if (c >= 'A' && c <= 'Z')
            c = static_cast<uint8_t>(c + ('a' - 'A'));
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

uint32_t hash_wide_lower(const wchar_t* s, size_t chars)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < chars; ++i) {
        wchar_t w = s[i];
        if (w >= L'A' && w <= L'Z')
            w = static_cast<wchar_t>(w + (L'a' - L'A'));
        if (w > 0x7F)
            continue;
        h ^= static_cast<uint8_t>(w);
        h *= 16777619u;
    }
    return h;
}

struct ModuleRef {
    uintptr_t base;
    uint32_t name_hash;
};

template <typename Fn>
bool for_each_module(Fn&& fn)
{
    auto* peb = peb_ptr();
    if (!peb)
        return false;
    auto* ldr = *reinterpret_cast<uint8_t**>(peb + 0x18);
    if (!ldr)
        return false;

    auto* head = reinterpret_cast<LIST_ENTRY*>(ldr + 0x20);
    auto* cur = head->Flink;
    size_t guard = 0;
    while (cur && cur != head && guard++ < 1024) {
        auto* entry = reinterpret_cast<uint8_t*>(cur) - 0x10;
        uintptr_t base = *reinterpret_cast<uintptr_t*>(entry + 0x30);
        auto* uname = reinterpret_cast<UNICODE_STRING*>(entry + 0x58);
        uint32_t h = 0;
        if (base && uname && uname->Buffer)
            h = hash_wide_lower(uname->Buffer, uname->Length / sizeof(wchar_t));
        if (base && fn(base, h))
            return true;
        cur = cur->Flink;
    }
    return false;
}

uintptr_t find_module(uint32_t module_hash)
{
    uintptr_t found = 0;
    for_each_module([&](uintptr_t base, uint32_t h) {
        if (h == module_hash) {
            found = base;
            return true;
        }
        return false;
    });
    return found;
}

uintptr_t resolve_export(uintptr_t base, uint32_t name_hash, int depth);

uintptr_t resolve_forwarder(uintptr_t base, const char* forwarder, int depth)
{
    if (!forwarder || depth >= 8)
        return 0;

    const char* dot = std::strchr(forwarder, '.');
    if (!dot || dot == forwarder)
        return 0;

    char module_name[128]{};
    size_t len = static_cast<size_t>(dot - forwarder);
    if (len >= sizeof(module_name) - 5)
        return 0;

    for (size_t i = 0; i < len; ++i) {
        char c = forwarder[i];
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
        module_name[i] = c;
    }
    // Forwarder module names are often extension-less ("NTDLL", "KERNELBASE").
    if (!std::strstr(module_name, ".dll")) {
        std::memcpy(module_name + len, ".dll", 5);
    }

    const char* func = dot + 1;
    if (!*func || *func == '#')
        return 0;

    uint32_t mod_hash = hash_ascii_lower(module_name);
    uint32_t func_hash = 0;
    {
        uint32_t h = 2166136261u;
        for (const char* p = func; *p; ++p) {
            h ^= static_cast<uint8_t>(*p);
            h *= 16777619u;
        }
        func_hash = h;
    }

    uintptr_t target = find_module(mod_hash);
    if (!target)
        return 0;
    return resolve_export(target, func_hash, depth + 1);
}

uintptr_t resolve_export(uintptr_t base, uint32_t name_hash, int depth)
{
    if (!base || depth >= 8)
        return 0;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return 0;

    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return 0;

    auto* exports = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
    if (!exports->NumberOfNames || exports->NumberOfNames > 0x10000)
        return 0;

    auto* names = reinterpret_cast<DWORD*>(base + exports->AddressOfNames);
    auto* ordinals = reinterpret_cast<WORD*>(base + exports->AddressOfNameOrdinals);
    auto* functions = reinterpret_cast<DWORD*>(base + exports->AddressOfFunctions);

    for (DWORD i = 0; i < exports->NumberOfNames; ++i) {
        const char* name = reinterpret_cast<const char*>(base + names[i]);
        uint32_t h = 2166136261u;
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(name); *p; ++p) {
            h ^= *p;
            h *= 16777619u;
        }
        if (h != name_hash)
            continue;

        const WORD ord = ordinals[i];
        if (ord >= exports->NumberOfFunctions)
            return 0;

        const DWORD rva = functions[ord];
        if (!rva)
            return 0;

        if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) {
            const char* forwarder = reinterpret_cast<const char*>(base + rva);
            return resolve_forwarder(base, forwarder, depth);
        }
        return base + rva;
    }
    return 0;
}

template <typename Fn, uint32_t NameHash>
Fn resolve_one(uint32_t module_hash)
{
    return reinterpret_cast<Fn>(resolve_api(module_hash, NameHash));
}

} // namespace

uintptr_t resolve_module(uint32_t module_hash)
{
    return find_module(module_hash);
}

uintptr_t resolve_api(uint32_t module_hash, uint32_t name_hash)
{
    uintptr_t base = find_module(module_hash);
    if (base) {
        uintptr_t result = resolve_export(base, name_hash, 0);
        if (result)
            return result;
    }

    // Forwarders can point at an ApiSet name that is not in the PEB list.
    // Fall back to scanning every loaded module for a direct export.
    uintptr_t found = 0;
    for_each_module([&](uintptr_t mod, uint32_t) {
        uintptr_t result = resolve_export(mod, name_hash, 0);
        if (result) {
            found = result;
            return true;
        }
        return false;
    });
    return found;
}

std::string random_title()
{
    char buf[24]{};
    std::snprintf(buf, sizeof(buf), "%08x%04x", random_u32(), random_u32() & 0xFFFFu);
    return std::string(buf);
}

uint32_t random_u32()
{
    static uint64_t state = 0;
    if (!state)
        state = __rdtsc() ^ 0x9E3779B97F4A7C15ull ^ reinterpret_cast<uintptr_t>(&state);
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return static_cast<uint32_t>(state ^ (state >> 32));
}

bool environment_clean()
{
    auto* peb = peb_ptr();
    if (!peb || !*reinterpret_cast<uint8_t**>(peb + 0x18))
        return false;

    if (peb[2]) // BeingDebugged
        return false;

    const uint32_t global_flag = *reinterpret_cast<uint32_t*>(peb + 0xBC);
    if ((global_flag & 0x70u) == 0x70u) // heap tail/free/validate flags set together
        return false;

    using nt_get_context_t = NTSTATUS(NTAPI*)(HANDLE, PCONTEXT);
    static auto nt_get_context = resolve_one<nt_get_context_t, fnv1a("NtGetContextThread")>(kNtdll);
    if (nt_get_context) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (nt_get_context(reinterpret_cast<HANDLE>(-2), &ctx) >= 0) {
            if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3 || ctx.Dr6 || ctx.Dr7)
                return false;
        }
    }

    using nt_query_t = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto nt_query = resolve_one<nt_query_t, fnv1a("NtQueryInformationProcess")>(kNtdll);
    if (!nt_query)
        return false;

    const HANDLE self = reinterpret_cast<HANDLE>(-1);
    ULONG returned = 0;

    ULONG_PTR debug_port = 0;
    NTSTATUS status = nt_query(self, 7, &debug_port, sizeof(debug_port), &returned);
    if (status >= 0 && debug_port)
        return false;

    HANDLE debug_object = nullptr;
    status = nt_query(self, 30, &debug_object, sizeof(debug_object), &returned);
    if (status >= 0 && debug_object)
        return false;

    ULONG debug_flags = 0;
    status = nt_query(self, 31, &debug_flags, sizeof(debug_flags), &returned);
    if (status >= 0 && debug_flags == 0)
        return false;

    return true;
}

bool init_protection()
{
    return environment_clean();
}

namespace sys {

HANDLE OpenProcess(DWORD access, BOOL inherit, DWORD pid)
{
    using F = HANDLE(WINAPI*)(DWORD, BOOL, DWORD);
    static F fn = resolve_one<F, fnv1a("OpenProcess")>(kKernel32);
    return fn ? fn(access, inherit, pid) : nullptr;
}

HANDLE OpenThread(DWORD access, BOOL inherit, DWORD tid)
{
    using F = HANDLE(WINAPI*)(DWORD, BOOL, DWORD);
    static F fn = resolve_one<F, fnv1a("OpenThread")>(kKernel32);
    return fn ? fn(access, inherit, tid) : nullptr;
}

BOOL ReadProcessMemory(HANDLE process, LPCVOID base, LPVOID buffer, SIZE_T size, SIZE_T* read)
{
    using F = BOOL(WINAPI*)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T*);
    static F fn = resolve_one<F, fnv1a("ReadProcessMemory")>(kKernel32);
    return fn ? fn(process, base, buffer, size, read) : FALSE;
}

BOOL WriteProcessMemory(HANDLE process, LPVOID base, LPCVOID buffer, SIZE_T size, SIZE_T* written)
{
    using F = BOOL(WINAPI*)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
    static F fn = resolve_one<F, fnv1a("WriteProcessMemory")>(kKernel32);
    return fn ? fn(process, base, buffer, size, written) : FALSE;
}

LPVOID VirtualAllocEx(HANDLE process, LPVOID address, SIZE_T size, DWORD type, DWORD protect)
{
    using F = LPVOID(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
    static F fn = resolve_one<F, fnv1a("VirtualAllocEx")>(kKernel32);
    return fn ? fn(process, address, size, type, protect) : nullptr;
}

BOOL VirtualProtectEx(HANDLE process, LPVOID address, SIZE_T size, DWORD protect, PDWORD old)
{
    using F = BOOL(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
    static F fn = resolve_one<F, fnv1a("VirtualProtectEx")>(kKernel32);
    return fn ? fn(process, address, size, protect, old) : FALSE;
}

BOOL VirtualFreeEx(HANDLE process, LPVOID address, SIZE_T size, DWORD type)
{
    using F = BOOL(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD);
    static F fn = resolve_one<F, fnv1a("VirtualFreeEx")>(kKernel32);
    return fn ? fn(process, address, size, type) : FALSE;
}

SIZE_T VirtualQueryEx(HANDLE process, LPCVOID address, PMEMORY_BASIC_INFORMATION info, SIZE_T length)
{
    using F = SIZE_T(WINAPI*)(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
    static F fn = resolve_one<F, fnv1a("VirtualQueryEx")>(kKernel32);
    return fn ? fn(process, address, info, length) : 0;
}

HANDLE CreateToolhelp32Snapshot(DWORD flags, DWORD pid)
{
    using F = HANDLE(WINAPI*)(DWORD, DWORD);
    static F fn = resolve_one<F, fnv1a("CreateToolhelp32Snapshot")>(kKernel32);
    return fn ? fn(flags, pid) : INVALID_HANDLE_VALUE;
}

BOOL Process32First(HANDLE snapshot, LPPROCESSENTRY32 entry)
{
    using F = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32);
    static F fn = resolve_one<F, fnv1a("Process32First")>(kKernel32);
    return fn ? fn(snapshot, entry) : FALSE;
}

BOOL Process32Next(HANDLE snapshot, LPPROCESSENTRY32 entry)
{
    using F = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32);
    static F fn = resolve_one<F, fnv1a("Process32Next")>(kKernel32);
    return fn ? fn(snapshot, entry) : FALSE;
}

BOOL Process32FirstW(HANDLE snapshot, LPPROCESSENTRY32W entry)
{
    using F = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32W);
    static F fn = resolve_one<F, fnv1a("Process32FirstW")>(kKernel32);
    return fn ? fn(snapshot, entry) : FALSE;
}

BOOL Process32NextW(HANDLE snapshot, LPPROCESSENTRY32W entry)
{
    using F = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32W);
    static F fn = resolve_one<F, fnv1a("Process32NextW")>(kKernel32);
    return fn ? fn(snapshot, entry) : FALSE;
}

BOOL Thread32First(HANDLE snapshot, LPTHREADENTRY32 entry)
{
    using F = BOOL(WINAPI*)(HANDLE, LPTHREADENTRY32);
    static F fn = resolve_one<F, fnv1a("Thread32First")>(kKernel32);
    return fn ? fn(snapshot, entry) : FALSE;
}

BOOL Thread32Next(HANDLE snapshot, LPTHREADENTRY32 entry)
{
    using F = BOOL(WINAPI*)(HANDLE, LPTHREADENTRY32);
    static F fn = resolve_one<F, fnv1a("Thread32Next")>(kKernel32);
    return fn ? fn(snapshot, entry) : FALSE;
}

BOOL DuplicateHandle(HANDLE source_process, HANDLE source, HANDLE target_process, LPHANDLE target,
    DWORD access, BOOL inherit, DWORD options)
{
    using F = BOOL(WINAPI*)(HANDLE, HANDLE, HANDLE, LPHANDLE, DWORD, BOOL, DWORD);
    static F fn = resolve_one<F, fnv1a("DuplicateHandle")>(kKernel32);
    return fn ? fn(source_process, source, target_process, target, access, inherit, options) : FALSE;
}

DWORD SuspendThread(HANDLE thread)
{
    using F = DWORD(WINAPI*)(HANDLE);
    static F fn = resolve_one<F, fnv1a("SuspendThread")>(kKernel32);
    return fn ? fn(thread) : static_cast<DWORD>(-1);
}

DWORD ResumeThread(HANDLE thread)
{
    using F = DWORD(WINAPI*)(HANDLE);
    static F fn = resolve_one<F, fnv1a("ResumeThread")>(kKernel32);
    return fn ? fn(thread) : static_cast<DWORD>(-1);
}

BOOL IsWow64Process(HANDLE process, PBOOL wow64)
{
    using F = BOOL(WINAPI*)(HANDLE, PBOOL);
    static F fn = resolve_one<F, fnv1a("IsWow64Process")>(kKernel32);
    return fn ? fn(process, wow64) : FALSE;
}

BOOL OpenProcessToken(HANDLE process, DWORD access, PHANDLE token)
{
    using F = BOOL(WINAPI*)(HANDLE, DWORD, PHANDLE);
    static F fn = resolve_one<F, fnv1a("OpenProcessToken")>(kAdvapi32);
    return fn ? fn(process, access, token) : FALSE;
}

BOOL GetTokenInformation(HANDLE token, TOKEN_INFORMATION_CLASS info_class, LPVOID info,
    DWORD length, PDWORD returned)
{
    using F = BOOL(WINAPI*)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);
    static F fn = resolve_one<F, fnv1a("GetTokenInformation")>(kAdvapi32);
    return fn ? fn(token, info_class, info, length, returned) : FALSE;
}

BOOL EnumProcessModulesEx(HANDLE process, HMODULE* modules, DWORD size, LPDWORD needed, DWORD filter)
{
    using F = BOOL(WINAPI*)(HANDLE, HMODULE*, DWORD, LPDWORD, DWORD);
    static F fn = resolve_one<F, fnv1a("K32EnumProcessModulesEx")>(kKernel32);
    return fn ? fn(process, modules, size, needed, filter) : FALSE;
}

DWORD GetModuleBaseNameA(HANDLE process, HMODULE module, LPSTR name, DWORD size)
{
    using F = DWORD(WINAPI*)(HANDLE, HMODULE, LPSTR, DWORD);
    static F fn = resolve_one<F, fnv1a("K32GetModuleBaseNameA")>(kKernel32);
    return fn ? fn(process, module, name, size) : 0;
}

HMODULE GetModuleHandleA(LPCSTR name)
{
    if (!name)
        return reinterpret_cast<HMODULE>(peb_image_base());
    return reinterpret_cast<HMODULE>(find_module(hash_ascii_lower(name)));
}

HMODULE GetModuleHandleW(LPCWSTR name)
{
    if (!name)
        return reinterpret_cast<HMODULE>(peb_image_base());
    size_t len = 0;
    while (name[len])
        ++len;
    return reinterpret_cast<HMODULE>(find_module(hash_wide_lower(name, len)));
}

HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES security,
    DWORD disposition, DWORD flags, HANDLE template_file)
{
    using F = HANDLE(WINAPI*)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    static F fn = resolve_one<F, fnv1a("CreateFileA")>(kKernel32);
    return fn ? fn(name, access, share, security, disposition, flags, template_file) : INVALID_HANDLE_VALUE;
}

HMODULE LoadLibraryA(LPCSTR name)
{
    using F = HMODULE(WINAPI*)(LPCSTR);
    static F fn = resolve_one<F, fnv1a("LoadLibraryA")>(kKernel32);
    return fn ? fn(name) : nullptr;
}

NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE process, PVOID base)
{
    using F = NTSTATUS(NTAPI*)(HANDLE, PVOID);
    static F fn = resolve_one<F, fnv1a("NtUnmapViewOfSection")>(kNtdll);
    return fn ? fn(process, base) : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS NTAPI NtCreateSection(PHANDLE section, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes,
    PLARGE_INTEGER maximum_size, ULONG page_protection, ULONG allocation_attributes, HANDLE file)
{
    using F = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    static F fn = resolve_one<F, fnv1a("NtCreateSection")>(kNtdll);
    return fn ? fn(section, access, attributes, maximum_size, page_protection, allocation_attributes, file)
              : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS NTAPI NtMapViewOfSection(HANDLE section, HANDLE process, PVOID* base, ULONG_PTR zero_bits,
    SIZE_T commit_size, PLARGE_INTEGER offset, PSIZE_T view_size, SECTION_INHERIT inherit,
    ULONG allocation_type, ULONG page_protection)
{
    using F = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T,
        SECTION_INHERIT, ULONG, ULONG);
    static F fn = resolve_one<F, fnv1a("NtMapViewOfSection")>(kNtdll);
    return fn ? fn(section, process, base, zero_bits, commit_size, offset, view_size, inherit,
                      allocation_type, page_protection)
              : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS NTAPI NtProtectVirtualMemory(HANDLE process, PVOID* base, PSIZE_T size,
    ULONG new_protection, PULONG old_protection)
{
    using F = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
    static F fn = resolve_one<F, fnv1a("NtProtectVirtualMemory")>(kNtdll);
    return fn ? fn(process, base, size, new_protection, old_protection)
              : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS NTAPI NtFlushInstructionCache(HANDLE process, PVOID base, SIZE_T size)
{
    using F = NTSTATUS(NTAPI*)(HANDLE, PVOID, SIZE_T);
    static F fn = resolve_one<F, fnv1a("NtFlushInstructionCache")>(kNtdll);
    return fn ? fn(process, base, size) : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS NTAPI NtQueryInformationProcess(HANDLE process, ULONG info_class, PVOID info,
    ULONG length, PULONG returned)
{
    using F = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static F fn = resolve_one<F, fnv1a("NtQueryInformationProcess")>(kNtdll);
    return fn ? fn(process, info_class, info, length, returned)
              : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS NTAPI NtQueryObject(HANDLE handle, ULONG info_class, PVOID info, ULONG length, PULONG returned)
{
    using F = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static F fn = resolve_one<F, fnv1a("NtQueryObject")>(kNtdll);
    return fn ? fn(handle, info_class, info, length, returned)
              : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS NTAPI NtSetIoCompletion(HANDLE completion, PVOID key, PVOID context, NTSTATUS status, ULONG_PTR info)
{
    using F = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR);
    static F fn = resolve_one<F, fnv1a("NtSetIoCompletion")>(kNtdll);
    return fn ? fn(completion, key, context, status, info)
              : static_cast<NTSTATUS>(0xC0000001L);
}

} // namespace sys
} // namespace orion
