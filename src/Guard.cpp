#include <process.h>
#include <stdlib.h>

#include "Guard.h"
#include "protect.h"
#include <cstring>

#include <TlHelp32.h>
#include <cwchar>
#include <atomic>
#include <string>
#include <thread>
#include <vector>

namespace yahooishere {
namespace {

constexpr size_t kstublen = 40;
constexpr size_t theslot = 30;

constexpr uint8_t kstubbytes[kstublen] = {

    0x53,
    0x48, 0x89, 0xCB,
    0x4F, 0x85, 0xC9,
    0x74, 0x0F,
    0x81, 0xFA, 0x00, 0x00, 0x00, 0x02,
    0x75, 0x07,
    0xB8, 0x22, 0x00, 0x00, 0xC0,
    0x5B,
    0xC3,
    0x48, 0x89, 0xD9,
    0x5B,
    0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,
    0xFF, 0xE0,
};

bool isdingus(HANDLE h) {
    BOOL flag = FALSE;
    return IsWow64Process(h, &flag) && flag;
}

bool isadminman(HANDLE h) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(h, TOKEN_QUERY, &token)) return true;
    TOKEN_ELEVATION elev{};
    DWORD got = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &got);
    CloseHandle(token);
    return !ok || elev.TokenIsElevated;
}

std::vector<DWORD> whosecans(DWORD robloxPid, DWORD selfPid) {
    std::vector<DWORD> peoples;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return peoples;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    std::string brand = OBF("Roblox");
    std::wstring wide_brand(brand.begin(), brand.end());
    orion::wipe_string(brand);

    for (BOOL round = Process32FirstW(snap, &pe); round; round = Process32NextW(snap, &pe)) {
        DWORD pid = pe.th32ProcessID;
        if (pid == 0 || pid == 4 || pid == robloxPid || pid == selfPid) continue;
        if (wcsstr(pe.szExeFile, wide_brand.c_str())) continue;

        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) continue;

        const bool cansdo = !isdingus(h) && !isadminman(h);
        CloseHandle(h);
        if (cansdo) peoples.push_back(pid);
    }
    CloseHandle(snap);
    return peoples;
}

bool hookeralone(DWORD victimPid, uintptr_t realNtOpen) {
    HANDLE h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, victimPid);
    if (!h) return false;


    LPVOID yoplace = VirtualAllocEx(h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!yoplace) { CloseHandle(h); return false; }

    uint8_t original[24]{};
    bool ok = ReadProcessMemory(h, (LPCVOID)realNtOpen, original, sizeof(original), nullptr) != 0;
    if (ok) ok = WriteProcessMemory(h, yoplace, original, sizeof(original), nullptr) != 0;

    std::vector<uint8_t> stub(kstubbytes, kstubbytes + kstublen);
    uint64_t thetruth = (uint64_t)yoplace;
    std::memcpy(&stub[theslot], &thetruth, sizeof(thetruth));
    if (ok) ok = WriteProcessMemory(h, (PVOID)((uint64_t)yoplace + 0x40), stub.data(), stub.size(), nullptr) != 0;

    if (ok) {
        DWORD prot = 0;
        VirtualProtectEx(h, yoplace, 0x1000, PAGE_EXECUTE_READ, &prot);
    }

    if (ok) {
        uint8_t jump[14] = { 0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        uint64_t sobig = (uint64_t)yoplace + 0x40;
        std::memcpy(&jump[6], &sobig, sizeof(sobig));

        DWORD before = 0;
        ok = VirtualProtectEx(h, (PVOID)realNtOpen, sizeof(jump), PAGE_EXECUTE_READWRITE, &before) != 0;
        if (ok) {
            ok = WriteProcessMemory(h, (PVOID)realNtOpen, jump, sizeof(jump), nullptr) != 0;
            DWORD after = 0;
            VirtualProtectEx(h, (PVOID)realNtOpen, sizeof(jump), before, &after);
        }
    }


    if (!ok) {
        VirtualFreeEx(h, yoplace, 0, MEM_RELEASE);
    }
    CloseHandle(h);
    return ok;
}

}

int hookcevery1(DWORD robloxPid, DWORD selfPid) {
    const uintptr_t ntme = orion::resolve_module(orion::kHashNtdll);
    const uintptr_t meh = ntme ? orion::resolve_api(orion::kHashNtdll, orion::kHashNtOpenProcess) : 0;
    if (!meh) return 0;
    const uintptr_t realNtOpen = meh;

    std::vector<DWORD> peoples = whosecans(robloxPid, selfPid);

    std::atomic<int> yessir{ 0 };
    std::vector<std::thread> chopsticks;
    chopsticks.reserve(peoples.size());

    for (DWORD pid : peoples) {
        chopsticks.emplace_back([pid, realNtOpen, &yessir] {
            if (hookeralone(pid, realNtOpen)) ++yessir;
        });
    }
    for (auto& chop : chopsticks) chop.join();

    return yessir.load();
}

}
