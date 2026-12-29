#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "section_loader.h"

#include "ntdll.h"
#include "process.h"
#include "thread_pool.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <vector>

namespace {

constexpr SIZE_T kMaxImageSize = 512ull * 1024 * 1024;
constexpr SIZE_T kMaxExportNames = 0x10000;
constexpr size_t kMaxDllName = 256;
constexpr size_t kMaxImportEntries = 0x10000;
constexpr size_t kMaxTlsCallbacks = 64;
constexpr int kMaxForwardDepth = 8;
constexpr uint64_t kCallSentinel = 0xFFFFFFFFFFFFFFFFull;
constexpr size_t kMaxFunctionTableEntries = 0x100000;

bool call_remote_function(HANDLE process, uintptr_t function, const std::array<uint64_t, 4>& args, uint64_t* result);

bool read_remote(HANDLE process, uintptr_t address, void* buffer, size_t size)
{
    SIZE_T got = 0;
    return ReadProcessMemory(process, (LPCVOID)address, buffer, size, &got) && got == size;
}

bool write_remote(HANDLE process, uintptr_t address, const void* buffer, size_t size)
{
    SIZE_T written = 0;
    return WriteProcessMemory(process, (PVOID)address, buffer, size, &written) && written == size;
}

bool protect_remote(HANDLE process, uintptr_t address, SIZE_T size, DWORD protection, DWORD* old = nullptr)
{
    if (!size)
        return false;

    const uintptr_t page_start = address & ~uintptr_t(0xFFF);
    const uintptr_t page_end = (address + size + 0xFFF) & ~uintptr_t(0xFFF);
    SIZE_T region = page_end - page_start;
    PVOID base = (PVOID)page_start;
    ULONG previous = 0;

    NTSTATUS status = NtProtectVirtualMemory(process, &base, &region, protection, &previous);
    if (old)
        *old = previous;
    return NT_SUCCESS(status);
}

bool read_remote_string(HANDLE process, uintptr_t address, char* out, size_t capacity)
{
    if (!capacity)
        return false;

    char chunk[64]{};
    size_t used = 0;

    while (used + 1 < capacity) {
        const size_t take = std::min(sizeof(chunk), capacity - used);
        if (!read_remote(process, address + used, chunk, take))
            return false;

        for (size_t i = 0; i < take; ++i) {
            out[used + i] = chunk[i];
            if (!chunk[i])
                return true;
        }
        used += take;
    }

    out[capacity - 1] = '\0';
    return false;
}

bool load_remote_module(HANDLE process, const char* dll_name, uintptr_t* out_base, int depth);

bool resolve_remote_export(HANDLE process, uintptr_t module, const char* name,
    WORD ordinal, bool by_ordinal, int depth, uintptr_t* out)
{
    if (!module || !out || depth > kMaxForwardDepth)
        return false;

    IMAGE_DOS_HEADER dos{};
    if (!read_remote(process, module, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    IMAGE_NT_HEADERS64 nt{};
    if (!read_remote(process, module + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE)
        return false;

    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!directory.VirtualAddress || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return false;

    IMAGE_EXPORT_DIRECTORY exports{};
    if (!read_remote(process, module + directory.VirtualAddress, &exports, sizeof(exports)))
        return false;

    if (!exports.NumberOfFunctions || exports.NumberOfFunctions > kMaxExportNames ||
        exports.NumberOfNames > kMaxExportNames)
        return false;

    DWORD function_rva = 0;

    if (by_ordinal) {
        if (ordinal < exports.Base)
            return false;
        const DWORD index = (DWORD)ordinal - exports.Base;
        if (index >= exports.NumberOfFunctions)
            return false;
        if (!read_remote(process, module + exports.AddressOfFunctions + index * sizeof(DWORD),
                &function_rva, sizeof(function_rva)))
            return false;
    } else {
        if (!name || !exports.NumberOfNames)
            return false;

        std::vector<DWORD> names(exports.NumberOfNames);
        std::vector<WORD> ordinals(exports.NumberOfNames);

        if (!read_remote(process, module + exports.AddressOfNames,
                names.data(), names.size() * sizeof(DWORD)) ||
            !read_remote(process, module + exports.AddressOfNameOrdinals,
                ordinals.data(), ordinals.size() * sizeof(WORD)))
            return false;

        char candidate[kMaxDllName]{};
        for (size_t i = 0; i < names.size(); ++i) {
            if (!read_remote_string(process, module + names[i], candidate, sizeof(candidate)))
                continue;
            if (std::strcmp(candidate, name) != 0)
                continue;

            const WORD index = ordinals[i];
            if (index >= exports.NumberOfFunctions)
                return false;
            if (!read_remote(process, module + exports.AddressOfFunctions + index * sizeof(DWORD),
                    &function_rva, sizeof(function_rva)))
                return false;
            break;
        }
    }

    if (!function_rva)
        return false;

    if (function_rva >= directory.VirtualAddress &&
        function_rva < directory.VirtualAddress + directory.Size)
    {
        char forwarder[kMaxDllName]{};
        if (!read_remote_string(process, module + function_rva, forwarder, sizeof(forwarder)))
            return false;

        char* dot = std::strchr(forwarder, '.');
        if (!dot)
            return false;
        *dot = '\0';

        char target_name[kMaxDllName]{};
        size_t target_len = std::strlen(dot + 1);
        if (!target_len || target_len >= sizeof(target_name))
            return false;
        std::memcpy(target_name, dot + 1, target_len + 1);

        char dll_name[kMaxDllName]{};
        const size_t dll_len = std::strlen(forwarder);
        if (!dll_len || dll_len + 5 >= sizeof(dll_name))
            return false;
        std::memcpy(dll_name, forwarder, dll_len + 1);
        if (!std::strchr(dll_name, '.')) {
            if (dll_len + 5 >= sizeof(dll_name))
                return false;
            std::memcpy(dll_name + dll_len, ".dll", 5);
        }

        uintptr_t dependency = 0;
        if (!load_remote_module(process, dll_name, &dependency, depth + 1))
            return false;

        bool target_is_ordinal = target_name[0] == '#';
        WORD target_ordinal = 0;
        if (target_is_ordinal) {
            char* end = nullptr;
            const unsigned long value = std::strtoul(target_name + 1, &end, 10);
            if (!end || *end || value > 0xFFFF)
                return false;
            target_ordinal = (WORD)value;
        }

        return resolve_remote_export(process, dependency,
            target_is_ordinal ? nullptr : target_name,
            target_ordinal, target_is_ordinal, depth + 1, out);
    }

    *out = module + function_rva;
    return true;
}

bool resolve_remote_export(HANDLE process, uintptr_t module, const char* name,
    WORD ordinal, bool by_ordinal, uintptr_t* out)
{
    return resolve_remote_export(process, module, name, ordinal, by_ordinal, 0, out);
}

bool load_remote_module(HANDLE process, const char* dll_name, uintptr_t* out_base, int depth)
{
    if (!dll_name || !*dll_name || !out_base || depth > kMaxForwardDepth)
        return false;

    uintptr_t existing = module_base(process, dll_name);
    if (existing) {
        *out_base = existing;
        return true;
    }

    const uintptr_t kernel32 = module_base(process, OBF("kernel32.dll").c_str());
    if (!kernel32)
        return false;

    uintptr_t load_library = 0;
    if (!resolve_remote_export(process, kernel32, OBF("LoadLibraryA").c_str(), 0, false, depth + 1, &load_library))
        return false;

    const size_t path_size = std::strlen(dll_name) + 1;
    if (path_size > 0x1000)
        return false;

    uintptr_t remote_path = (uintptr_t)VirtualAllocEx(process, nullptr, path_size,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_path)
        return false;

    if (!write_remote(process, remote_path, dll_name, path_size)) {
        VirtualFreeEx(process, (PVOID)remote_path, 0, MEM_RELEASE);
        return false;
    }

    uint64_t result = 0;
    const bool called = call_remote_function(process, load_library,
        { remote_path, 0, 0, 0 }, &result);

    VirtualFreeEx(process, (PVOID)remote_path, 0, MEM_RELEASE);

    if (!called || !result)
        return false;

    *out_base = (uintptr_t)result;
    return true;
}

bool call_remote_function(HANDLE process, uintptr_t function, const std::array<uint64_t, 4>& args, uint64_t* result)
{
    if (!process || !function || !result)
        return false;

    uintptr_t page = (uintptr_t)VirtualAllocEx(process, nullptr, 0x1000,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!page)
        return false;

    const uintptr_t result_cell = page + 0x100;

    std::vector<uint8_t> code;
    code.reserve(96);

    auto put = [&](std::initializer_list<uint8_t> bytes) {
        code.insert(code.end(), bytes.begin(), bytes.end());
    };
    auto put_u64 = [&](uint64_t value) {
        uint8_t raw[8]{};
        std::memcpy(raw, &value, sizeof(raw));
        code.insert(code.end(), raw, raw + 8);
    };

    // sub rsp, 0x28
    put({ 0x48, 0x83, 0xEC, 0x28 });
    // mov rcx, args[0]
    put({ 0x48, 0xB9 });
    put_u64(args[0]);
    // mov rdx, args[1]
    put({ 0x48, 0xBA });
    put_u64(args[1]);
    // mov r8, args[2]
    put({ 0x49, 0xB8 });
    put_u64(args[2]);
    // mov r9, args[3]
    put({ 0x49, 0xB9 });
    put_u64(args[3]);
    // mov rax, function
    put({ 0x48, 0xB8 });
    put_u64(function);
    // call rax
    put({ 0xFF, 0xD0 });
    // add rsp, 0x28
    put({ 0x48, 0x83, 0xC4, 0x28 });
    // mov r10, result_cell
    put({ 0x49, 0xBA });
    put_u64(result_cell);
    // mov [r10], rax
    put({ 0x49, 0x89, 0x02 });
    // ret
    put({ 0xC3 });

    const uint64_t sentinel = kCallSentinel;
    if (!write_remote(process, result_cell, &sentinel, sizeof(sentinel)) ||
        !write_remote(process, page, code.data(), code.size())) {
        VirtualFreeEx(process, (PVOID)page, 0, MEM_RELEASE);
        return false;
    }

    if (!run_in_thread_pool(process, (PVOID)page)) {
        VirtualFreeEx(process, (PVOID)page, 0, MEM_RELEASE);
        return false;
    }

    uint64_t observed = sentinel;
    bool completed = false;
    for (int i = 0; i < 1000; ++i) {
        if (read_remote(process, result_cell, &observed, sizeof(observed)) && observed != sentinel) {
            completed = true;
            break;
        }
        Sleep(10);
    }

    if (completed) {
        *result = observed;
        Sleep(15);
        VirtualFreeEx(process, (PVOID)page, 0, MEM_RELEASE);
        return true;
    }

    return false;
}

bool apply_relocations(std::vector<uint8_t>& image, const IMAGE_NT_HEADERS64& nt, uintptr_t base)
{
    const uintptr_t preferred = nt.OptionalHeader.ImageBase;
    const uintptr_t delta = base - preferred;
    if (!delta)
        return true;

    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!directory.VirtualAddress || !directory.Size)
        return true;

    if ((SIZE_T)directory.VirtualAddress >= image.size() ||
        directory.Size > image.size() - directory.VirtualAddress)
        return false;

    size_t offset = 0;
    while (offset + sizeof(IMAGE_BASE_RELOCATION) <= directory.Size) {
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, image.data() + directory.VirtualAddress + offset, sizeof(block));

        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            block.SizeOfBlock > directory.Size - offset)
            return false;

        const size_t entry_count = (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);
        const size_t entries_offset = directory.VirtualAddress + offset + sizeof(IMAGE_BASE_RELOCATION);

        for (size_t i = 0; i < entry_count; ++i) {
            USHORT entry = 0;
            std::memcpy(&entry, image.data() + entries_offset + i * sizeof(USHORT), sizeof(entry));

            const USHORT type = entry >> 12;
            const USHORT page_offset = entry & 0x0FFF;
            const uintptr_t target = (uintptr_t)block.VirtualAddress + page_offset;

            if (type == IMAGE_REL_BASED_ABSOLUTE)
                continue;

            size_t width = 0;
            if (type == IMAGE_REL_BASED_DIR64)
                width = sizeof(uint64_t);
            else if (type == IMAGE_REL_BASED_HIGHLOW)
                width = sizeof(uint32_t);
            else if (type == IMAGE_REL_BASED_HIGH || type == IMAGE_REL_BASED_LOW)
                width = sizeof(uint16_t);
            else
                return false;

            if (target >= image.size() || width > image.size() - target)
                return false;

            if (type == IMAGE_REL_BASED_DIR64) {
                uint64_t value = 0;
                std::memcpy(&value, image.data() + target, sizeof(value));
                value += (uint64_t)delta;
                std::memcpy(image.data() + target, &value, sizeof(value));
            } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                uint32_t value = 0;
                std::memcpy(&value, image.data() + target, sizeof(value));
                value += (uint32_t)delta;
                std::memcpy(image.data() + target, &value, sizeof(value));
            } else if (type == IMAGE_REL_BASED_HIGH) {
                uint16_t value = 0;
                std::memcpy(&value, image.data() + target, sizeof(value));
                value = (uint16_t)(value + HIWORD(delta));
                std::memcpy(image.data() + target, &value, sizeof(value));
            } else if (type == IMAGE_REL_BASED_LOW) {
                uint16_t value = 0;
                std::memcpy(&value, image.data() + target, sizeof(value));
                value = (uint16_t)(value + LOWORD(delta));
                std::memcpy(image.data() + target, &value, sizeof(value));
            }
        }

        offset += block.SizeOfBlock;
    }

    return true;
}

bool resolve_imports(HANDLE process, std::vector<uint8_t>& image, const IMAGE_NT_HEADERS64& nt, uintptr_t base)
{
    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!directory.VirtualAddress || !directory.Size)
        return true;

    if ((SIZE_T)directory.VirtualAddress >= image.size() ||
        directory.Size > image.size() - directory.VirtualAddress)
        return false;

    const size_t max_descriptors = std::min<size_t>(directory.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR), 4096);
    const size_t descriptors_offset = directory.VirtualAddress;

    for (size_t descriptor_index = 0; descriptor_index < max_descriptors; ++descriptor_index) {
        IMAGE_IMPORT_DESCRIPTOR descriptor{};
        std::memcpy(&descriptor,
            image.data() + descriptors_offset + descriptor_index * sizeof(descriptor),
            sizeof(descriptor));

        if (!descriptor.Name)
            break;

        const size_t name_offset = descriptor.Name;
        if (name_offset >= image.size())
            return false;

        const char* dll_name = (const char*)image.data() + name_offset;
        const void* terminator = std::memchr(dll_name, '\0', image.size() - name_offset);
        if (!terminator)
            return false;

        uintptr_t dependency = 0;
        if (!load_remote_module(process, dll_name, &dependency, 0))
            return false;

        const DWORD lookup_rva = descriptor.OriginalFirstThunk ? descriptor.OriginalFirstThunk : descriptor.FirstThunk;
        if (!lookup_rva || !descriptor.FirstThunk)
            return false;
        if (lookup_rva >= image.size() || descriptor.FirstThunk >= image.size())
            return false;

        for (size_t i = 0; i < kMaxImportEntries; ++i) {
            const size_t lookup_offset = lookup_rva + i * sizeof(IMAGE_THUNK_DATA64);
            const size_t iat_offset = descriptor.FirstThunk + i * sizeof(IMAGE_THUNK_DATA64);
            if (lookup_offset + sizeof(IMAGE_THUNK_DATA64) > image.size() ||
                iat_offset + sizeof(IMAGE_THUNK_DATA64) > image.size())
                return false;

            IMAGE_THUNK_DATA64 thunk{};
            std::memcpy(&thunk, image.data() + lookup_offset, sizeof(thunk));
            if (!thunk.u1.AddressOfData)
                break;

            uintptr_t resolved = 0;
            if (IMAGE_SNAP_BY_ORDINAL64(thunk.u1.Ordinal)) {
                const WORD ordinal = (WORD)IMAGE_ORDINAL64(thunk.u1.Ordinal);
                if (!resolve_remote_export(process, dependency, nullptr, ordinal, true, &resolved))
                    return false;
            } else {
                const size_t hint_offset = thunk.u1.AddressOfData;
                if (hint_offset + sizeof(IMAGE_IMPORT_BY_NAME) > image.size())
                    return false;
                const char* import_name = (const char*)image.data() + hint_offset + sizeof(WORD);
                const void* end = std::memchr(import_name, '\0', image.size() - (hint_offset + sizeof(WORD)));
                if (!end)
                    return false;
                if (!resolve_remote_export(process, dependency, import_name, 0, false, &resolved))
                    return false;
            }

            IMAGE_THUNK_DATA64 value{};
            value.u1.Function = (ULONG_PTR)resolved;
            std::memcpy(image.data() + iat_offset, &value, sizeof(value));
        }
    }

    return true;
}

bool restore_protections(HANDLE process, std::vector<uint8_t>& image,
    const IMAGE_NT_HEADERS64& nt, uintptr_t base)
{
    const SIZE_T image_size = nt.OptionalHeader.SizeOfImage;
    const SIZE_T header_size = std::min<SIZE_T>(nt.OptionalHeader.SizeOfHeaders, image_size);
    if (header_size && !protect_remote(process, base, header_size, PAGE_READONLY))
        return false;

    IMAGE_DOS_HEADER dos{};
    if (image.size() < sizeof(dos))
        return false;
    std::memcpy(&dos, image.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || (SIZE_T)dos.e_lfanew >= image_size)
        return false;

    const size_t section_table = (size_t)dos.e_lfanew + sizeof(DWORD) +
        sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    if (section_table > image.size() ||
        (size_t)nt.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) >
            image.size() - section_table)
        return false;

    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        std::memcpy(&section, image.data() + section_table + i * sizeof(section), sizeof(section));

        SIZE_T size = section.Misc.VirtualSize ? section.Misc.VirtualSize : section.SizeOfRawData;
        if (!size || section.VirtualAddress >= image_size)
            continue;
        if (size > image_size - section.VirtualAddress)
            size = image_size - section.VirtualAddress;

        const DWORD characteristics = section.Characteristics;
        const bool executable = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        const bool writable = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;

        DWORD protection = PAGE_READONLY;
        if (executable && writable)
            protection = PAGE_EXECUTE_READWRITE;
        else if (executable)
            protection = PAGE_EXECUTE_READ;
        else if (writable)
            protection = PAGE_READWRITE;

        if (!protect_remote(process, base + section.VirtualAddress, size, protection))
            return false;
    }

    return true;
}

uintptr_t find_ldrp_handle_tls_data(HANDLE process, uintptr_t ntdll)
{
    if (!process || !ntdll)
        return 0;

    IMAGE_DOS_HEADER dos{};
    if (!read_remote(process, ntdll, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    IMAGE_NT_HEADERS64 nt{};
    if (!read_remote(process, ntdll + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE)
        return 0;

    const DWORD section_count = nt.FileHeader.NumberOfSections;
    if (!section_count || section_count > 32)
        return 0;

    const uintptr_t section_headers =
        ntdll + dos.e_lfanew + sizeof(nt.Signature) + sizeof(IMAGE_FILE_HEADER) +
        nt.FileHeader.SizeOfOptionalHeader;

    std::vector<IMAGE_SECTION_HEADER> sections(section_count);
    if (!read_remote(process, section_headers, sections.data(),
            sections.size() * sizeof(IMAGE_SECTION_HEADER)))
        return 0;

    uintptr_t text_rva = 0;
    DWORD text_size = 0;
    for (DWORD i = 0; i < section_count; ++i) {
        if (std::memcmp(sections[i].Name, ".text", 5) == 0) {
            text_rva = sections[i].VirtualAddress;
            text_size = sections[i].Misc.VirtualSize;
            break;
        }
    }

    if (!text_rva || !text_size || text_size > 0x10000000)
        return 0;

    std::vector<uint8_t> text(text_size);
    if (!read_remote(process, ntdll + text_rva, text.data(), text.size()))
        return 0;

    struct Pattern {
        const uint8_t* bytes;
        const char* mask;
    };

    static const Pattern patterns[] = {
        { (const uint8_t*)"\x4C\x8B\xDC\x49\x89\x5B\x00\x49\x89\x73\x00\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x00\x01\x00\x00",
          "xxxxxx?xxx?xxxxxxxxxxxxxxxx" },
        { (const uint8_t*)"\x48\x89\x5C\x24\x00\x48\x89\x74\x24\x00\x48\x89\x7C\x24\x00\x41\x54\x41\x56\x41\x57\x48\x81\xEC\x00\x01\x00\x00",
          "xxxx?xxxx?xxxx?xxxxxxxxxxxxx" },
        { (const uint8_t*)"\x74\x33\x44\x8D\x43\x09", "xxxxxx" },
        { (const uint8_t*)"\x74\x33\x44\x8B\x43\x3C\x4C\x8D\x4B\x3C", "xxxxxxxxxx" },
        { (const uint8_t*)"\x74\x33\x44\x8B\x43\x3C\x4C\x8D\x4B\x3C\x45\x33\xDB", "xxxxxxxxxxxxx" },
        { (const uint8_t*)"\x33\xF6\x85\xC0\x79\x03", "xxxxxx" },
        { (const uint8_t*)"\x74\x53\x44\x8B\x43\x3C\x4C\x8D\x4B\x3C", "xxxxxxxxxx" },
        { (const uint8_t*)"\x74\x33\x44\x8B\x43\x40", "xxxxxx" },
        { (const uint8_t*)"\x74\x53\x44\x8B\x4B\x3C\x4C\x8D\x4B\x3C", "xxxxxxxxxx" },
        { (const uint8_t*)"\x4C\x8D\x1D\x00\x00\x00\x00\x44\x8B\x43\x3C\x4C\x8D\x4B\x3C",
          "xxx????xxxxxxxx" },
        { (const uint8_t*)"\x48\x0F\xAB\x05", "xxxx" },
        { (const uint8_t*)"\xF7\x40\x34\x00\x00\xF0\x00", "xxxxxxx" },
        { (const uint8_t*)"\xF7\x41\x34\x00\x00\xF0\x00", "xxxxxxx" },
    };

    for (const auto& pattern : patterns) {
        const size_t mask_length = std::strlen(pattern.mask);
        for (size_t i = 0; i + mask_length <= text.size(); ++i) {
            bool match = true;
            for (size_t j = 0; j < mask_length; ++j) {
                if (pattern.mask[j] == 'x' && text[i + j] != pattern.bytes[j]) {
                    match = false;
                    break;
                }
            }
            if (!match)
                continue;

            for (size_t j = i; j >= 3; --j) {
                if (text[j - 1] == 0xCC && text[j - 2] == 0xCC && text[j - 3] == 0xCC)
                    return ntdll + text_rva + j;
            }
            break;
        }
    }

    return 0;
}

bool setup_tls(HANDLE process, std::vector<uint8_t>& image,
    const IMAGE_NT_HEADERS64& nt, uintptr_t base)
{
    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (!directory.VirtualAddress || !directory.Size)
        return true;

    if ((SIZE_T)directory.VirtualAddress >= image.size() ||
        directory.Size < sizeof(IMAGE_TLS_DIRECTORY64) ||
        directory.Size > image.size() - directory.VirtualAddress)
        return false;

    IMAGE_TLS_DIRECTORY64 tls{};
    std::memcpy(&tls, image.data() + directory.VirtualAddress, sizeof(tls));

    const uintptr_t ntdll = module_base(process, OBF("ntdll.dll").c_str());
    if (!ntdll)
        return false;

    const uintptr_t ldrp_handle_tls = find_ldrp_handle_tls_data(process, ntdll);
    if (!ldrp_handle_tls)
        return false;

    uintptr_t entry_memory = (uintptr_t)VirtualAllocEx(process, nullptr, 0x1000,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!entry_memory)
        return false;

    uint8_t entry_buffer[0x200]{};
    for (size_t off : { size_t{0x00}, size_t{0x10}, size_t{0x20} }) {
        const uintptr_t self_link = entry_memory + off;
        std::memcpy(entry_buffer + off, &self_link, sizeof(self_link));
        std::memcpy(entry_buffer + off + sizeof(uintptr_t), &self_link, sizeof(self_link));
    }
    const uintptr_t entry_point = base + nt.OptionalHeader.AddressOfEntryPoint;
    std::memcpy(entry_buffer + 0x30, &base, sizeof(base));
    std::memcpy(entry_buffer + 0x38, &entry_point, sizeof(entry_point));
    const ULONG image_size = nt.OptionalHeader.SizeOfImage;
    std::memcpy(entry_buffer + 0x40, &image_size, sizeof(image_size));

    if (!write_remote(process, entry_memory, entry_buffer, sizeof(entry_buffer)))
        return false;

    uint64_t status = 0;
    if (!call_remote_function(process, ldrp_handle_tls, { entry_memory, 0, 0, 0 }, &status))
        return false;
    if (!NT_SUCCESS((NTSTATUS)status))
        return false;

    if (tls.AddressOfCallBacks) {
        if (tls.AddressOfCallBacks < base ||
            tls.AddressOfCallBacks >= base + nt.OptionalHeader.SizeOfImage)
            return false;

        const size_t callbacks_offset = (size_t)(tls.AddressOfCallBacks - base);
        for (size_t i = 0; i < kMaxTlsCallbacks; ++i) {
            if (callbacks_offset + (i + 1) * sizeof(uintptr_t) > image.size())
                return false;

            uintptr_t callback = 0;
            std::memcpy(&callback, image.data() + callbacks_offset + i * sizeof(uintptr_t),
                sizeof(callback));
            if (!callback)
                break;

            if (callback < base || callback >= base + nt.OptionalHeader.SizeOfImage)
                return false;

            uint64_t ignored = 0;
            if (!call_remote_function(process, callback, { base, 1, 0, 0 }, &ignored))
                return false;
        }
    }

    return true;
}

bool register_function_table(HANDLE process, std::vector<uint8_t>& image,
    const IMAGE_NT_HEADERS64& nt, uintptr_t base)
{
    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!directory.VirtualAddress || !directory.Size)
        return true;

    if ((SIZE_T)directory.VirtualAddress >= image.size() ||
        directory.Size > image.size() - directory.VirtualAddress)
        return false;

    const uintptr_t ntdll = module_base(process, OBF("ntdll.dll").c_str());
    if (!ntdll)
        return false;

    uintptr_t add_table = 0;
    if (!resolve_remote_export(process, ntdll, OBF("RtlAddFunctionTable").c_str(), 0, false, &add_table))
        return false;

    const size_t count = directory.Size / sizeof(RUNTIME_FUNCTION);
    if (!count || count > kMaxFunctionTableEntries)
        return false;

    uint64_t result = 0;
    if (!call_remote_function(process, add_table,
            { base + directory.VirtualAddress, count, base, 0 }, &result))
        return false;

    return result != 0;
}

} // namespace

bool inject_dll_section(HANDLE process, const std::string& full_path, uintptr_t* out_base)
{
    if (!process || !out_base)
        return false;

    std::error_code error;
    if (!std::filesystem::exists(full_path, error) || error)
        return false;

    HANDLE file = CreateFileA(full_path.c_str(), FILE_EXECUTE | FILE_READ_DATA,
        FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER file_size{};
    if (!GetFileSizeEx(file, &file_size) || file_size.QuadPart <= 0 ||
        (uint64_t)file_size.QuadPart > kMaxImageSize) {
        CloseHandle(file);
        return false;
    }

    HANDLE section = nullptr;
    NTSTATUS status = NtCreateSection(&section,
        SECTION_MAP_READ | SECTION_MAP_EXECUTE | SECTION_MAP_WRITE | SECTION_QUERY,
        nullptr, nullptr, PAGE_EXECUTE_READ, SEC_IMAGE, file);
    CloseHandle(file);

    if (!NT_SUCCESS(status) || !section)
        return false;

    PVOID view_base = nullptr;
    SIZE_T view_size = 0;
    status = NtMapViewOfSection(section, process, &view_base, 0, 0, nullptr, &view_size,
        ViewUnmap, 0, PAGE_EXECUTE_READ);
    CloseHandle(section);

    if (!NT_SUCCESS(status) || !view_base)
        return false;

    const uintptr_t base = (uintptr_t)view_base;
    auto cleanup = [&]() {
        NtUnmapViewOfSection(process, view_base);
        return false;
    };

    if (!view_size || view_size > kMaxImageSize)
        return cleanup();

    IMAGE_DOS_HEADER dos{};
    if (!read_remote(process, base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return cleanup();

    IMAGE_NT_HEADERS64 nt{};
    if (!read_remote(process, base + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return cleanup();

    const SIZE_T image_size = nt.OptionalHeader.SizeOfImage;
    if (image_size < nt.OptionalHeader.SizeOfHeaders || image_size > kMaxImageSize ||
        nt.FileHeader.NumberOfSections == 0 || nt.FileHeader.NumberOfSections > 96)
        return cleanup();

    std::vector<uint8_t> image(image_size);
    if (!read_remote(process, base, image.data(), image.size()))
        return cleanup();

    std::memcpy(&dos, image.data(), sizeof(dos));
    std::memcpy(&nt, image.data() + dos.e_lfanew, sizeof(nt));

    if (!apply_relocations(image, nt, base))
        return cleanup();

    if (!resolve_imports(process, image, nt, base))
        return cleanup();

    if (!protect_remote(process, base, image_size, PAGE_EXECUTE_READWRITE))
        return cleanup();

    if (!write_remote(process, base, image.data(), image.size()))
        return cleanup();

    if (!restore_protections(process, image, nt, base))
        return cleanup();

    NtFlushInstructionCache(process, (PVOID)base, image_size);

    if (!register_function_table(process, image, nt, base))
        return cleanup();

    if (!setup_tls(process, image, nt, base))
        return cleanup();

    if (nt.OptionalHeader.AddressOfEntryPoint) {
        if (nt.OptionalHeader.AddressOfEntryPoint >= image_size)
            return cleanup();

        uint64_t entry_result = 0;
        if (!call_remote_function(process, base + nt.OptionalHeader.AddressOfEntryPoint,
                { base, 1, 0, 0 }, &entry_result))
            return cleanup();
        if (!entry_result)
            return cleanup();
    }

    *out_base = base;
    return true;
}
