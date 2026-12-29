#pragma once

#include <cstdint>
#include <vector>

struct Patch {
    std::vector<uintptr_t> rvas;
    std::vector<uint8_t> bytes;
};

// All credits for the patches is from leaf

namespace Update {
    inline constexpr const char* RobloxVersion = "version-dad5a61e875c45b3";

    // Control Flow Guard
    inline const std::vector<uintptr_t> cfg = {
        0xA7F1F0
    };

    // Remap Check
    inline const std::vector<uintptr_t> remap_patch = {
        0x8CAEB7
    };

    // LoadLibrary
    inline const std::vector<uintptr_t> dll_intercept = {
        0x538B70
    };
    inline const std::vector<uintptr_t> nt_section_block = {
        0x59C375
    };

    // Whitelist Check
    inline const std::vector<uintptr_t> whitelist_check = {
        0x8F1FFD
    };

    // Console Check
    inline const std::vector<uintptr_t> console_check = {
        0x48F124
    };

    // Yara Caller
    inline const std::vector<uintptr_t> yara_caller = {
        0x61ED8F
    };

    // Trampolines Integrity Check
    inline const std::vector<uintptr_t> trampolines_check = {
        0x43AF30
    };

    // Integrity Checks
    inline const std::vector<uintptr_t> nop_6bytes = {
        0x7E1DA9, 0x7E2675, 0x7E447F, 0x7E6AD4, 0x80779B, 0x821F43, 0x82FA87, 0x83270E, 0x89D252
    };

    // Static Checks
    inline const std::vector<uintptr_t> jmp_short_eb = {
        0x221AF7, 0x2239FA, 0x225B1A, 0x2271CA, 0x2298C3, 0x22B929, 0x22D8C6, 0x22F3FB, 0x23147A, 0x235253,
        0x236566, 0x239A54, 0x23C0FC, 0x23D763, 0x23F5CE, 0x2485A0, 0x2DE9AE, 0x384F3B, 0x3A0D8E, 0x3BD67F,
        0x3C87AF, 0x3CA430, 0x3F246F, 0x4096B9, 0x40C9BB, 0x4187D8, 0x440637, 0x448FAD, 0x4A681F, 0x4ECDB8,
        0x4F1A9D, 0x500BA5, 0x51F92B, 0x5357AB, 0x5DB2BF, 0x5F2AEB, 0x60708E, 0x6A3B5C, 0x6A684C, 0x6A9ABE,
        0x6AB4FA, 0x6C75C5, 0x70B3BD, 0x715C92, 0x71E997, 0x72428D, 0x7288B3, 0x72DEEC, 0x738E11, 0x73DC50,
        0x746F15, 0x764D6F, 0x77EF0E, 0x7D4090, 0x7D626B, 0x7D732B, 0x7D8361, 0x7D93F9, 0x7DB7E6, 0x7DBD55,
        0x7DC59A, 0x7DD83A, 0x7DE465, 0x7DEC41, 0x7E2C63, 0x7E3692, 0x7E5F76, 0x81A3C1, 0x8293EA, 0x82AF69,
        0x830158, 0x8641B9, 0x8894E7, 0x89B271, 0x8AD506, 0x8B9916, 0x8C39C6, 0x8F9028, 0x94B3C4, 0x9528AA,
        0x95304E, 0x9699E5, 0x9882BE, 0x9B2FF5, 0x9F0364, 0x9F873D, 0x9FFB76, 0xA062C3, 0xA110A1, 0xA3C800,
        0xACDF48, 0xB0F043, 0xB3E3D7, 0xBD2C00, 0xC423D5, 0xC4E43C, 0xC5D835, 0xC98017, 0xCEF14D, 0xCF7BA5,
        0xCF8EC9, 0xD89FD1, 0xDAE8C8, 0x1095678, 0x10A991A, 0x10E1943, 0x1112340
    };

    // Patch byte sets
    inline const std::vector<uint8_t> bytes_cfg = { 0xFF, 0xE0, 0xC3 };
    inline const std::vector<uint8_t> bytes_jmp_far = { 0x90, 0xE9 };
    inline const std::vector<uint8_t> bytes_ret = { 0xC3 };
    inline const std::vector<uint8_t> bytes_console_check = { 0x38, 0xC9, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_3b = { 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_6b = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_jmp_short = { 0xEB };
}

inline std::vector<Patch> GetPatches() {
    return {
        { Update::cfg, Update::bytes_cfg },
        { Update::remap_patch, Update::bytes_jmp_far },
        { Update::dll_intercept, Update::bytes_ret },
        { Update::nt_section_block, Update::bytes_jmp_far },
        { Update::whitelist_check, Update::bytes_jmp_far },
        { Update::console_check, Update::bytes_console_check },
        { Update::yara_caller, Update::bytes_nop_3b },
        { Update::trampolines_check, Update::bytes_nop_6b },
        { Update::nop_6bytes, Update::bytes_nop_6b },
        { Update::jmp_short_eb, Update::bytes_jmp_short }
    };
}
