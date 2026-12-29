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

    // NtCreateThreadEx for External Checks
    inline const std::vector<uintptr_t> external_check = {
        0x4C02F6, 0x782C94, 0xCAD556
    };

    inline const std::vector<uintptr_t> console_check = {
        0x48F124
    };

    inline const std::vector<uintptr_t> remap_patch = {
        0x46C243
    };

    inline const std::vector<uintptr_t> trampolines_check = {
        0x9528AA
    };

    // Yara Caller
    inline const std::vector<uintptr_t> yara_caller = {
        0x61ED8F
    };

    // Process Scan
    inline const std::vector<uintptr_t> process_scan = {
        0x832A3D
    };

    inline const std::vector<uintptr_t> block_encrypt = {
        0x7E8762
    };

    inline const std::vector<uintptr_t> nop_4bytes = {
        0x943598
    };

    // Integrity Checks
    inline const std::vector<uintptr_t> nop_6bytes = {
        0xBE668B, 0x7E1DA9, 0x7E2675, 0x7E447F, 0x7E6AD4, 0x80779B, 0x8179BD, 0x8193AC,
        0x821F43, 0x82E9EF, 0x82FA87, 0x83270E, 0x834F96, 0x837CF3, 0x83AA83, 0x84910F,
        0x89D252, 0x8A66D1, 0x8C4B3A, 0x97CCB8, 0x9E70BC
    };

    inline const std::vector<uintptr_t> sig_patch = {
        0xDB01D0
    };

    inline const std::vector<uintptr_t> ret_c3 = {
        0x538B70
    };

    inline const std::vector<uintptr_t> cfg = {
        0xA7F1F0
    };

    // Static Checks
    inline const std::vector<uintptr_t> jmp_short_eb = {
        0x221AF7, 0x2239FA, 0x225B1A, 0x2271CA, 0x2298C3, 0x22D8C6, 0x22F3FB, 0x23147A,
        0x235253, 0x236566, 0x239A54, 0x23C0FC, 0x23D763, 0x23F5CE, 0x2D7F06, 0x3A0D8E,
        0x3B4725, 0x3BD67F, 0x3C1B05, 0x3F246F, 0x4096B9, 0x40C9BB, 0x43F202, 0x43FB39,
        0x4405B7, 0x441158, 0x442222, 0x443F34, 0x445238, 0x448FAD, 0x468675, 0x46DB61,
        0x47E0AE, 0x4C4050, 0x4C92D8, 0x4CAA6F, 0x4CB4FE, 0x4CBF41, 0x4CEAA2, 0x4CF724,
        0x4D0C2E, 0x500BA5, 0x51F92B, 0x5357AB, 0x53CF7A, 0x54BD6E, 0x559295, 0x57A4A4,
        0x586707, 0x5B5F66, 0x5D99CA, 0x5DB2BF, 0x5E1AE4, 0x5F2AEB, 0x60708E, 0x61ECB3,
        0x6A3989, 0x6A684C, 0x6A6F18, 0x6A98D4, 0x6A9ABE, 0x6AB4FA, 0x715C92, 0x72428D,
        0x72DEEC, 0x738E11, 0x73DC50, 0x746F15, 0x74AE03, 0x763BA8, 0x764D6F, 0x76B6F1,
        0x780ACE, 0x7888FE, 0x7D3C05, 0x7D4090, 0x7D4D7F, 0x7D626B, 0x7D6F9D, 0x7D7185,
        0x7D732B, 0x7D7E42, 0x7D8088, 0x7D8361, 0x7D9128, 0x7D93F9, 0x7DA0DE, 0x7DB271,
        0x7DB7E6, 0x7DBD55, 0x7DC59A, 0x7DD83A, 0x7DE465, 0x7E2901, 0x7E2C63, 0x7E2CFC,
        0x7E3692, 0x7E5F76, 0x807B6C, 0x81A3C1, 0x8222EC, 0x8293EA, 0x82AF69, 0x830158,
        0x83089D, 0x83C40E, 0x8590A6, 0x859BD5, 0x85A617, 0x85B137, 0x85BBBD, 0x85C420,
        0x85CFFE, 0x85DC3A, 0x85E606, 0x85F822, 0x8894E7, 0x89B271, 0x8A9818, 0x8AD506,
        0x8B9916, 0x8C1F91, 0x8C39C6, 0x8DD295, 0x8EA325, 0x8F9028, 0x933C90, 0x93BD60,
        0x93DB19, 0x93EC4F, 0x94117D, 0x942BA3, 0x94B3C4, 0x94B6BE, 0x95304E, 0x965A36,
        0x965AC2, 0x965C94, 0x9699E5, 0x96F675, 0x97E33A, 0x980D9A, 0x9846F4, 0x9882BE,
        0x98AB76, 0x9943A8, 0x996219, 0x996CA1, 0x9984D1, 0x9B2FF5, 0x9C07E3, 0x9C3828,
        0x9DAC45, 0x9DD27E, 0x9E6346, 0x9E7780, 0x9F873D, 0x9FFB76, 0xA062C3, 0xA0EBBE,
        0xA110A1, 0xA23BCC, 0xA39D91, 0xA3C800, 0xAB4698, 0xACDF48, 0xB0F043, 0xB3E3D7,
        0xB8FE8B, 0xBBC004, 0xBC49E7, 0xBE6D2A, 0xC00442, 0xC053B2, 0xC18B0F, 0xC19707,
        0xC1A29D, 0xC1AE94, 0xC1B842, 0xC1CA70, 0xC1D3E4, 0xC1DE5A, 0xC2164C, 0xC239B9,
        0xC27E63, 0xC5D835, 0xC98017, 0xCC9B6F, 0xCCA4BB, 0xCCAF00, 0xCCBAD2, 0xCCC45C,
        0xCCCB63, 0xCCD61B, 0xCCECCE, 0xCEF14D, 0xCF8EC9, 0xD89FD1, 0xD8BE2F, 0xDAE8C8,
        0xDB8BC1, 0xDBA837, 0x10A991A, 0x10E1943, 0x1112340, 0x114508D
    };

    // Patch byte sets
    inline const std::vector<uint8_t> bytes_xor_eax = { 0x31, 0xC0 };
    inline const std::vector<uint8_t> bytes_cmp_eax_nop = { 0x38, 0xC0, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_2b = { 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_3b = { 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_4b = { 0x90, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_nop_6b = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    inline const std::vector<uint8_t> bytes_jmp_far = { 0x90, 0xE9 };
    inline const std::vector<uint8_t> bytes_patch_4b = { 0x41, 0xB2, 0x01, 0xC3 };
    inline const std::vector<uint8_t> bytes_ret = { 0xC3 };
    inline const std::vector<uint8_t> bytes_jmp_short = { 0xEB };
    inline const std::vector<uint8_t> bytes_patch_2b = { 0xFF, 0xE0 };
}

inline std::vector<Patch> GetPatches() {
    return {
        { Update::cfg, Update::bytes_patch_2b },
        { Update::remap_patch, Update::bytes_jmp_far },
        { Update::trampolines_check, Update::bytes_jmp_short },
        { Update::yara_caller, Update::bytes_nop_3b },
        { Update::process_scan, Update::bytes_nop_3b },
        { Update::block_encrypt, Update::bytes_jmp_far },
        { Update::sig_patch, Update::bytes_patch_4b },
        { Update::ret_c3, Update::bytes_ret },
        { Update::external_check, Update::bytes_xor_eax },
        { Update::console_check, Update::bytes_cmp_eax_nop },
        { Update::nop_4bytes, Update::bytes_nop_4b },
        { Update::nop_6bytes, Update::bytes_nop_6b },
        { Update::jmp_short_eb, Update::bytes_jmp_short }
    };
}
