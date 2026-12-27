#pragma once

#include <cstdint>
#include <vector>

struct Patch {
    std::vector<uintptr_t> rvas;
    std::vector<uint8_t> bytes;
};

// All credits for the patches is from leaf

namespace Update {
    // Roblox client build these patches were made for. Bump this together with
    // the RVA blocks below; injection refuses to run on any other build.
    inline constexpr const char* RobloxVersion = "version-52ce6b53b208434f";

    // Control Flow Guard
    inline const std::vector<uintptr_t> cfg = {
        0x191DA0
    };

    // Remap Check
    inline const std::vector<uintptr_t> remap_patch = {
        0x2EB53C
    };

    // NtCreateThreadEx for External Checks
    inline const std::vector<uintptr_t> external_check = {
        0x293388, 0xDD33C3
    };

    // LoadLibrary
    inline const std::vector<uintptr_t> dll_intercept = {
        0xA969C0
    };
    inline const std::vector<uintptr_t> dll_sig_check = {
        0xBC6308
    };
    inline const std::vector<uintptr_t> nt_section_block = {
        0x637D77
    };

    // Whitelist Check
    inline const std::vector<uintptr_t> whitelist_check = {
        0x4389D0
    };

    // Console Check
    inline const std::vector<uintptr_t> console_check = {
        0x2631C1
    };

    // Yara Caller
    inline const std::vector<uintptr_t> yara_caller = {
        0x31D6A7
    };

    // Process Scan
    inline const std::vector<uintptr_t> process_scan = {
        0x391254
    };

    // Trampolines Integrity Check
    inline const std::vector<uintptr_t> trampolines_check = {
        0x413A6A
    };

    // Integrity Checks
    inline const std::vector<uintptr_t> nop_6bytes = {
        0x33E47B, 0x34DD37, 0x35C143, 0x361573, 0x3665FA, 0x36B357, 0x3811C0, 0x389740, 0x390E69, 0x39546E,
        0x471F53, 0x49107B
    };

    // Static Checks
    inline const std::vector<uintptr_t> jmp_short_eb = {
        0x1003B5, 0x145475, 0x146FF3, 0x1622E9, 0x164039, 0x186E12, 0x1E7BB8, 0x229613, 0x2347F5, 0x2AFD4C,
        0x2F7C07, 0x3242D7, 0x330B62, 0x332992, 0x33320E, 0x333CBD, 0x33451D, 0x3352E8, 0x335F13, 0x3371AD,
        0x3381A8, 0x338F31, 0x33A156, 0x33A8CD, 0x33BCA9, 0x33CFBA, 0x33D90C, 0x360189, 0x369C2C, 0x3A9830,
        0x3B1901, 0x3C05D7, 0x3C6EF1, 0x41336C, 0x442ABF, 0x4716B9, 0x4806FC, 0x540A01, 0x5AD6A8, 0x5D01EB,
        0x5DEE64, 0x6159E7, 0x641A0A, 0x6500F0, 0x996495, 0x9AD7E9, 0x9D6901, 0x9EC245, 0xB53E74, 0xBC61DD,
        0xCA21A1, 0xCDD43A, 0xD1721E, 0xD3D6E0, 0xD92C85, 0xDA33BB, 0xDB3CEF, 0xDB48E1, 0xDB647F, 0xDBB1FC,
        0xDD1412, 0xDD7E18, 0xE60B84, 0xE61F52, 0xE6272E, 0xEB98FC
    };

    // Patch byte sets
    inline const std::vector<uint8_t> bytes_cfg = { 0xFF, 0xE0, 0xC3 };
    inline const std::vector<uint8_t> bytes_jmp_far = { 0x90, 0xE9 };
    inline const std::vector<uint8_t> bytes_xor_eax = { 0x31, 0xC0 };
    inline const std::vector<uint8_t> bytes_ret = { 0xC3 };
    inline const std::vector<uint8_t> bytes_sig_check = { 0x41, 0xB3, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_console_check = { 0x38, 0xC9, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_2b = { 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_3b = { 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_6b = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_jmp_short = { 0xEB };
}

inline std::vector<Patch> GetPatches() {
    return {
        { Update::cfg, Update::bytes_cfg },
        { Update::remap_patch, Update::bytes_jmp_far },
        { Update::external_check, Update::bytes_xor_eax },
        { Update::dll_intercept, Update::bytes_ret },
        { Update::dll_sig_check, Update::bytes_sig_check },
        { Update::nt_section_block, Update::bytes_jmp_far },
        { Update::whitelist_check, Update::bytes_jmp_far },
        { Update::console_check, Update::bytes_console_check },
        { Update::yara_caller, Update::bytes_nop_2b },
        { Update::process_scan, Update::bytes_nop_3b },
        { Update::trampolines_check, Update::bytes_jmp_short },
        { Update::nop_6bytes, Update::bytes_nop_6b },
        { Update::jmp_short_eb, Update::bytes_jmp_short }
    };
}
