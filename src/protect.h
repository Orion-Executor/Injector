#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <Windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <cstddef>
#include <cstdint>
#include <string>

// psapi.h aliases these names to their K32* exports through macros. Undefine
// them before declaring our wrappers so the namespace members keep the plain
// Win32 names, then map the plain names to the wrappers at the bottom.
#undef EnumProcessModulesEx
#undef GetModuleBaseNameA

typedef enum _ORION_SECTION_INHERIT {
    ViewShare = 1,
    ViewUnmap = 2
} SECTION_INHERIT;

namespace orion {

constexpr uint32_t fnv1a(const char* s)
{
    uint32_t h = 2166136261u;
    while (*s) {
        h ^= static_cast<uint8_t>(*s++);
        h *= 16777619u;
    }
    return h;
}

constexpr uint32_t rol32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

inline constexpr uint32_t kHashKernel32 = fnv1a("kernel32.dll");
inline constexpr uint32_t kHashKernelBase = fnv1a("kernelbase.dll");
inline constexpr uint32_t kHashNtdll = fnv1a("ntdll.dll");
inline constexpr uint32_t kHashAdvapi32 = fnv1a("advapi32.dll");
inline constexpr uint32_t kHashNtOpenProcess = fnv1a("NtOpenProcess");
inline constexpr uint32_t kHashNtSetIoCompletion = fnv1a("NtSetIoCompletion");

// Compile-time XOR string. The plaintext literal never reaches the binary:
// the consteval constructor encodes it and decrypt() rebuilds it on demand
// from volatile reads so the optimizer cannot fold it back to plaintext.
template <size_t N, uint32_t Seed>
struct EncStr {
    char data[N];

    constexpr EncStr(const char (&s)[N]) : data{}
    {
        for (size_t i = 0; i < N; ++i) {
            const uint32_t k = Seed ^ static_cast<uint32_t>(i * 0x45D9F3Bu) ^ (Seed >> ((i & 7) * 4));
            data[i] = static_cast<char>(static_cast<uint8_t>(s[i]) ^ static_cast<uint8_t>(k ^ (k >> 8)));
        }
    }

    __declspec(noinline) std::string decrypt() const
    {
        // Drop the literal's trailing NUL so callers get a normal std::string
        // (size()/c_str() behave exactly like the original literal).
        std::string out(N ? N - 1 : 0, '\0');
        const volatile char* src = data;
        for (size_t i = 0; i < out.size(); ++i) {
            const uint32_t k = Seed ^ static_cast<uint32_t>(i * 0x45D9F3Bu) ^ (Seed >> ((i & 7) * 4));
            out[i] = static_cast<char>(static_cast<uint8_t>(src[i]) ^ static_cast<uint8_t>(k ^ (k >> 8)));
        }
        return out;
    }
};

template <uint32_t Seed, size_t N>
consteval EncStr<N, Seed> make_enc(const char (&s)[N])
{
    return EncStr<N, Seed>(s);
}

inline void wipe_memory(void* p, size_t n)
{
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    while (n--)
        *b++ = 0;
}

inline void wipe_string(std::string& s)
{
    if (!s.empty()) {
        wipe_memory(s.data(), s.size());
        s.clear();
    }
}

std::string random_title();
uint32_t random_u32();

uintptr_t resolve_module(uint32_t module_hash);
uintptr_t resolve_api(uint32_t module_hash, uint32_t name_hash);
bool environment_clean();
bool init_protection();

namespace sys {

HANDLE OpenProcess(DWORD access, BOOL inherit, DWORD pid);
HANDLE OpenThread(DWORD access, BOOL inherit, DWORD tid);
BOOL ReadProcessMemory(HANDLE process, LPCVOID base, LPVOID buffer, SIZE_T size, SIZE_T* read);
BOOL WriteProcessMemory(HANDLE process, LPVOID base, LPCVOID buffer, SIZE_T size, SIZE_T* written);
LPVOID VirtualAllocEx(HANDLE process, LPVOID address, SIZE_T size, DWORD type, DWORD protect);
BOOL VirtualProtectEx(HANDLE process, LPVOID address, SIZE_T size, DWORD protect, PDWORD old);
BOOL VirtualFreeEx(HANDLE process, LPVOID address, SIZE_T size, DWORD type);
SIZE_T VirtualQueryEx(HANDLE process, LPCVOID address, PMEMORY_BASIC_INFORMATION info, SIZE_T length);
HANDLE CreateToolhelp32Snapshot(DWORD flags, DWORD pid);
BOOL Process32First(HANDLE snapshot, LPPROCESSENTRY32 entry);
BOOL Process32Next(HANDLE snapshot, LPPROCESSENTRY32 entry);
BOOL Process32FirstW(HANDLE snapshot, LPPROCESSENTRY32W entry);
BOOL Process32NextW(HANDLE snapshot, LPPROCESSENTRY32W entry);
BOOL Thread32First(HANDLE snapshot, LPTHREADENTRY32 entry);
BOOL Thread32Next(HANDLE snapshot, LPTHREADENTRY32 entry);
BOOL DuplicateHandle(HANDLE source_process, HANDLE source, HANDLE target_process, LPHANDLE target,
    DWORD access, BOOL inherit, DWORD options);
DWORD SuspendThread(HANDLE thread);
DWORD ResumeThread(HANDLE thread);
BOOL IsWow64Process(HANDLE process, PBOOL wow64);
BOOL OpenProcessToken(HANDLE process, DWORD access, PHANDLE token);
BOOL GetTokenInformation(HANDLE token, TOKEN_INFORMATION_CLASS info_class, LPVOID info,
    DWORD length, PDWORD returned);
BOOL EnumProcessModulesEx(HANDLE process, HMODULE* modules, DWORD size, LPDWORD needed, DWORD filter);
DWORD GetModuleBaseNameA(HANDLE process, HMODULE module, LPSTR name, DWORD size);
HMODULE GetModuleHandleA(LPCSTR name);
HMODULE GetModuleHandleW(LPCWSTR name);
HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES security,
    DWORD disposition, DWORD flags, HANDLE template_file);
HMODULE LoadLibraryA(LPCSTR name);

NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE process, PVOID base);
NTSTATUS NTAPI NtCreateSection(PHANDLE section, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes,
    PLARGE_INTEGER maximum_size, ULONG page_protection, ULONG allocation_attributes, HANDLE file);
NTSTATUS NTAPI NtMapViewOfSection(HANDLE section, HANDLE process, PVOID* base, ULONG_PTR zero_bits,
    SIZE_T commit_size, PLARGE_INTEGER offset, PSIZE_T view_size, SECTION_INHERIT inherit,
    ULONG allocation_type, ULONG page_protection);
NTSTATUS NTAPI NtProtectVirtualMemory(HANDLE process, PVOID* base, PSIZE_T size,
    ULONG new_protection, PULONG old_protection);
NTSTATUS NTAPI NtFlushInstructionCache(HANDLE process, PVOID base, SIZE_T size);
NTSTATUS NTAPI NtQueryInformationProcess(HANDLE process, ULONG info_class, PVOID info,
    ULONG length, PULONG returned);
NTSTATUS NTAPI NtQueryObject(HANDLE handle, ULONG info_class, PVOID info, ULONG length, PULONG returned);
NTSTATUS NTAPI NtSetIoCompletion(HANDLE completion, PVOID key, PVOID context, NTSTATUS status, ULONG_PTR info);

} // namespace sys

} // namespace orion

#define OBF(s) (orion::make_enc<static_cast<uint32_t>(__COUNTER__ * 2654435761u + __LINE__ * 131u)>(s).decrypt())

#ifndef ORION_PROTECT_NO_MACROS

// Route the high-signal Win32/NT calls through runtime-resolved pointers so
// the injector's import table carries none of the injection primitives.
#undef EnumProcessModulesEx
#undef GetModuleBaseNameA

#define OpenProcess orion::sys::OpenProcess
#define OpenThread orion::sys::OpenThread
#define ReadProcessMemory orion::sys::ReadProcessMemory
#define WriteProcessMemory orion::sys::WriteProcessMemory
#define VirtualAllocEx orion::sys::VirtualAllocEx
#define VirtualProtectEx orion::sys::VirtualProtectEx
#define VirtualFreeEx orion::sys::VirtualFreeEx
#define VirtualQueryEx orion::sys::VirtualQueryEx
#define CreateToolhelp32Snapshot orion::sys::CreateToolhelp32Snapshot
#define Process32First orion::sys::Process32First
#define Process32Next orion::sys::Process32Next
#define Process32FirstW orion::sys::Process32FirstW
#define Process32NextW orion::sys::Process32NextW
#define Thread32First orion::sys::Thread32First
#define Thread32Next orion::sys::Thread32Next
#define DuplicateHandle orion::sys::DuplicateHandle
#define SuspendThread orion::sys::SuspendThread
#define ResumeThread orion::sys::ResumeThread
#define IsWow64Process orion::sys::IsWow64Process
#define OpenProcessToken orion::sys::OpenProcessToken
#define GetTokenInformation orion::sys::GetTokenInformation
#define EnumProcessModulesEx orion::sys::EnumProcessModulesEx
#define GetModuleBaseNameA orion::sys::GetModuleBaseNameA
#define GetModuleHandleA orion::sys::GetModuleHandleA
#define GetModuleHandleW orion::sys::GetModuleHandleW
#define CreateFileA orion::sys::CreateFileA
#define NtUnmapViewOfSection orion::sys::NtUnmapViewOfSection
#define NtCreateSection orion::sys::NtCreateSection
#define NtMapViewOfSection orion::sys::NtMapViewOfSection
#define NtProtectVirtualMemory orion::sys::NtProtectVirtualMemory
#define NtFlushInstructionCache orion::sys::NtFlushInstructionCache
#define NtQueryInformationProcess orion::sys::NtQueryInformationProcess
#define NtQueryObject orion::sys::NtQueryObject
#define NtSetIoCompletion orion::sys::NtSetIoCompletion

#endif
