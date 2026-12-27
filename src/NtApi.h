#pragma once
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>

namespace ntah {

template <typename T>
inline T grabber(const char* name) {
    HMODULE dll = GetModuleHandleW(L"ntdll.dll");
    return dll ? reinterpret_cast<T>(GetProcAddress(dll, name)) : nullptr;
}

using NtSuspendProcess_t      = LONG (NTAPI*)(HANDLE);
using NtResumeProcess_t       = LONG (NTAPI*)(HANDLE);
using NtUnmapViewOfSection_t  = LONG (NTAPI*)(HANDLE, PVOID);

using NtQueryInformationProcess_t = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQueryObject_t             = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtSetIoCompletion_t         = LONG (NTAPI*)(HANDLE, PVOID, PVOID, LONG, ULONG_PTR);

using NtCreateThreadEx_t = LONG (NTAPI*)(
    PHANDLE     outThread,
    ACCESS_MASK desiredAccess,
    PVOID       objAttributes,
    HANDLE      processHandle,
    PVOID       entryPoint,
    PVOID       argument,
    ULONG       createFlags,
    SIZE_T      zeroBits,
    SIZE_T      stackReserve,
    SIZE_T      stackCommit,
    PVOID       attrList);

}
