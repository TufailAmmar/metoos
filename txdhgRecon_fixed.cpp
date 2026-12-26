// Required for IP_ADAPTER_ADDRESSES / PIP_ADAPTER_ADDRESSES (Vista+)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <oleauto.h>
#include <intrin.h>
#include <iphlpapi.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

#if !defined(_M_IX86)
#error "This DLL is x86-only. Build targeting Win32 (x86)."
#endif

// ============================================================
// Minimal CRT replacements — avoids libcmt.lib dependency.
// Some are called by compiler-generated code (struct zero-init -> memset,
// IsEqualGUID macro -> memcmp), so they must have the exact CRT names.
// ============================================================

void* __cdecl memcpy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (n--) *d++ = *s++;
    return dst;
}

void* __cdecl memset(void* dst, int c, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    unsigned char b = (unsigned char)c;
    while (n--) *d++ = b;
    return dst;
}

int __cdecl memcmp(const void* s1, const void* s2, size_t n)
{
    const unsigned char* a = (const unsigned char*)s1;
    const unsigned char* b = (const unsigned char*)s2;
    while (n--) {
        if (*a != *b) return (int)(*a - *b);
        a++; b++;
    }
    return 0;
}

char* __cdecl txdhg_strstr(const char* haystack, const char* needle)
{
    if (!haystack || !needle) return NULL;
    if (!*needle) return (char*)haystack;
    while (*haystack) {
        const char* h = haystack;
        const char* n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
        if (!*n) return (char*)haystack;
        haystack++;
    }
    return NULL;
}

wchar_t* __cdecl txdhg_wcsrchr(const wchar_t* s, wchar_t c)
{
    const wchar_t* last = NULL;
    while (*s) {
        if (*s == c) last = s;
        s++;
    }
    return (wchar_t*)last;
}

// ============================================================
// Export macro for host process to call via GetProcAddress
// ============================================================

#define HWID_API __declspec(dllexport)

// ============================================================
// Constants
// ============================================================

#define MAX_TARGET_NAME_LEN   64
#define TRAMPOLINE_SIZE       0x40
#define SHARED_MAP_NAME       L"Local\\MS_RPC_SSP_SHARED"
#define XOR_KEY               0xA5A5A5A5
#define HWID_CHECK_VALUE      508040

// ============================================================
// HWID Shared Memory (read from target application)
// ============================================================

#define HWID_SHARED_NAMES_COUNT 4
static const WCHAR* g_hwidSharedNames[] =
{
    L"Local\\uDigi_HWID",
    L"Local\\IRFAN_HWID",
    L"Local\\UFXR_HWID",
    L"Local\\uDigi_HWIDFXR_HWID"
};

// ============================================================
// Conditional hook groups — bitmask to enable only needed hooks
// ============================================================
#define HOOK_NONE            0x00000000
#define HOOK_VOLUME          0x00000001   // GetVolumeInformationW/A
#define HOOK_HOSTNAME        0x00000002   // GetComputerNameExW/A
#define HOOK_MAC             0x00000004   // GetAdaptersAddresses/Info
#define HOOK_DISK            0x00000008   // DeviceIoControl
#define HOOK_FIRMWARE        0x00000010   // GetSystemFirmwareTable
#define HOOK_GETPROCADDRESS  0x00000020   // GetProcAddress interception
#define HOOK_REGISTRY        0x00000040   // RegQueryValueExW/A
#define HOOK_WMI             0x00000080   // CoCreateInstance (WMI COM)
#define HOOK_CPUID           0x00000100   // CPUID VEH trap (high detection)
#define HOOK_ALL             0xFFFFFFFF

typedef struct _HWID_SHARED_MEM {
    DWORD   Magic;              // 0x55465852 ('UFXR' / little-endian 'RXFU')
    DWORD   Version;
    WCHAR   SMBIOS_UUID[64];
    WCHAR   Baseboard_Serial[64];
    WCHAR   Baseboard_Manufacturer[64];
    WCHAR   Baseboard_Product[64];
    WCHAR   System_Serial[64];
    WCHAR   BIOS_Vendor[64];
    WCHAR   BIOS_Version[64];
    WCHAR   CPU_ID[32];
    WCHAR   CPU_Name[128];
    WCHAR   Disk_Serial[64];
    WCHAR   Disk_Model[128];
    WCHAR   System_Manufacturer[64];
    WCHAR   System_Product[128];
    DWORD   Volume_Serial;
    WCHAR   MAC_Address[32];
    WCHAR   Machine_Guid[64];
    WCHAR   Host_Name_1[128];
    WCHAR   Host_Name_2[128];
} HWID_SHARED_MEM, *PHWID_SHARED_MEM;

// ============================================================
// IAT Hooking
// ============================================================

typedef struct _IAT_HOOK_ENTRY
{
    HMODULE  hModule;
    LPCSTR   targetModule;
    LPCSTR   targetFunc;
    PVOID*   iatSlot;
    PROC     originalProc;
    struct _IAT_HOOK_ENTRY* next;
} IAT_HOOK_ENTRY, *PIAT_HOOK_ENTRY;

static PIAT_HOOK_ENTRY g_iatHookList = NULL;
static CRITICAL_SECTION g_iatHookCriticalSection;

static PROC GetIATEntryAddress(HMODULE hModule, LPCSTR targetModuleName, LPCSTR targetFuncName)
{
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)hModule;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)hModule + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return NULL;

    DWORD importRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD importSize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (importRVA == 0 || importSize == 0) return NULL;

    PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)hModule + importRVA);

    for (; importDesc->Name; importDesc++)
    {
        LPCSTR modName = (LPCSTR)((BYTE*)hModule + importDesc->Name);
        if (lstrcmpiA(modName, targetModuleName) != 0)
            continue;

        PIMAGE_THUNK_DATA32 origThunk = (PIMAGE_THUNK_DATA32)((BYTE*)hModule + importDesc->OriginalFirstThunk);
        PIMAGE_THUNK_DATA32 firstThunk  = (PIMAGE_THUNK_DATA32)((BYTE*)hModule + importDesc->FirstThunk);

        if (!origThunk || !firstThunk) continue;

        DWORD i = 0;
        while (origThunk[i].u1.Ordinal)
        {
            if (IMAGE_SNAP_BY_ORDINAL(origThunk[i].u1.Ordinal))
            {
                i++;
                continue;
            }

            PIMAGE_IMPORT_BY_NAME importByName =
                (PIMAGE_IMPORT_BY_NAME)((BYTE*)hModule + origThunk[i].u1.AddressOfData);

            if (lstrcmpiA((const char*)importByName->Name, targetFuncName) == 0)
            {
                // Return the slot in FirstThunk (the IAT entry to patch)
                return (PROC)&firstThunk[i];
            }
            i++;
        }
    }

    return NULL;
}

// Delay-load import directory index (same value as Windows SDK)
#ifndef IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
#define IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT 13
#endif

// Delay-load descriptor layout (matches Windows SDK IMAGE_DELAYLOAD_DESCRIPTOR)
typedef struct txdhg_DELAYLOAD_DESCRIPTOR {
    DWORD   grAttrs;
    DWORD   DllNameRVA;
    DWORD   ModuleHandleRVA;
    DWORD   ImportAddressTableRVA;   // FirstThunk equivalent
    DWORD   ImportNameTableRVA;      // OriginalFirstThunk equivalent
    DWORD   BoundImportAddressTableRVA;
    DWORD   UnloadInformationTableRVA;
    DWORD   dwTimeStamp;
} txdhg_DELAYLOAD_DESCRIPTOR, *Ptxdhg_DELAYLOAD_DESCRIPTOR;

// Extended GetIATEntryAddress that also scans the delay-load import directory.
// Targets that delay-load kernel32.dll (or any other hooked DLL) will have their
// import thunks in this directory instead of the regular import directory.
static PROC GetIATEntryAddressDelayLoad(HMODULE hModule, LPCSTR targetModuleName, LPCSTR targetFuncName)
{
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)hModule;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)hModule + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return NULL;

    DWORD delayRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
    DWORD delaySize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size;
    if (delayRVA == 0 || delaySize == 0) return NULL;

    Ptxdhg_DELAYLOAD_DESCRIPTOR delayDesc = (Ptxdhg_DELAYLOAD_DESCRIPTOR)((BYTE*)hModule + delayRVA);

    for (; delayDesc->DllNameRVA; delayDesc++)
    {
        LPCSTR modName = (LPCSTR)((BYTE*)hModule + delayDesc->DllNameRVA);
        if (lstrcmpiA(modName, targetModuleName) != 0)
            continue;

        PIMAGE_THUNK_DATA32 origThunk = (PIMAGE_THUNK_DATA32)((BYTE*)hModule + delayDesc->ImportNameTableRVA);
        PIMAGE_THUNK_DATA32 firstThunk  = (PIMAGE_THUNK_DATA32)((BYTE*)hModule + delayDesc->ImportAddressTableRVA);

        if (!origThunk || !firstThunk) continue;

        DWORD i = 0;
        while (origThunk[i].u1.Ordinal)
        {
            if (IMAGE_SNAP_BY_ORDINAL(origThunk[i].u1.Ordinal))
            {
                i++;
                continue;
            }

            PIMAGE_IMPORT_BY_NAME importByName =
                (PIMAGE_IMPORT_BY_NAME)((BYTE*)hModule + origThunk[i].u1.AddressOfData);

            if (lstrcmpiA((const char*)importByName->Name, targetFuncName) == 0)
            {
                return (PROC)&firstThunk[i];
            }
            i++;
        }
    }

    return NULL;
}

// Wrapper: try regular import directory first, then fall back to delay-load.
static PROC GetIATEntryAddressEx(HMODULE hModule, LPCSTR targetModuleName, LPCSTR targetFuncName)
{
    PROC pSlot = GetIATEntryAddress(hModule, targetModuleName, targetFuncName);
    if (pSlot) return pSlot;
    return GetIATEntryAddressDelayLoad(hModule, targetModuleName, targetFuncName);
}

// ---- Debug log to file (no CRT, safe in DllMain) ----
static void DebugLogDword(const WCHAR* label, DWORD val);
static void DebugLogStr(const WCHAR* label, const WCHAR* msg);

static BOOL HookIATFunction(HMODULE hModule, LPCSTR targetModule, LPCSTR targetFunc,
                            PROC pHook, PROC* ppOriginal)
{
    if (!hModule || !targetModule || !targetFunc || !pHook || !ppOriginal)
        return FALSE;

    // Convert module handle to name for logging
    WCHAR modName[MAX_PATH] = { 0 };
    GetModuleFileNameW(hModule, modName, MAX_PATH);

    EnterCriticalSection(&g_iatHookCriticalSection);
    {
        PROC pIATSlot = (PROC)GetIATEntryAddressEx(hModule, targetModule, targetFunc);
        if (!pIATSlot)
        {
            DebugLogStr(L"IAT_MISS", modName);
            LeaveCriticalSection(&g_iatHookCriticalSection);
            return FALSE;
        }

        DWORD oldProtect = 0;
        if (!VirtualProtect(pIATSlot, sizeof(PROC), PAGE_READWRITE, &oldProtect))
        {
            LeaveCriticalSection(&g_iatHookCriticalSection);
            return FALSE;
        }

        PROC original = *(PROC*)pIATSlot;
        *ppOriginal = original;

        // Write the hook
        SIZE_T written = 0;
        if (!WriteProcessMemory(GetCurrentProcess(), pIATSlot, &pHook, sizeof(PROC), &written))
        {
            VirtualProtect(pIATSlot, sizeof(PROC), oldProtect, &oldProtect);
            LeaveCriticalSection(&g_iatHookCriticalSection);
            return FALSE;
        }

        VirtualProtect(pIATSlot, sizeof(PROC), oldProtect, &oldProtect);
        FlushInstructionCache(GetCurrentProcess(), pIATSlot, sizeof(PROC));

        // Track this hook for cleanup
        PIAT_HOOK_ENTRY entry = (PIAT_HOOK_ENTRY)HeapAlloc(GetProcessHeap(), 0, sizeof(IAT_HOOK_ENTRY));
        if (entry)
        {
            entry->hModule = hModule;
            entry->targetModule = targetModule;
            entry->targetFunc = targetFunc;
            entry->iatSlot = (PVOID*)pIATSlot;
            entry->originalProc = original;
            entry->next = g_iatHookList;
            g_iatHookList = entry;
        }

        DebugLogStr(L"IAT_HOOKED", modName);
        LeaveCriticalSection(&g_iatHookCriticalSection);
        return TRUE;
    }
    LeaveCriticalSection(&g_iatHookCriticalSection);
    return FALSE;
}

static void UnhookIATFunction(PROC pHook)
{
    EnterCriticalSection(&g_iatHookCriticalSection);
    {
        PIAT_HOOK_ENTRY prev = NULL;
        PIAT_HOOK_ENTRY curr = g_iatHookList;

        while (curr)
        {
            // We match by hook function pointer
            if ((PROC)curr->originalProc == NULL) { /* skip */ }
            else
            {
                // Check if any tracked hook's slot still contains our hook
                DWORD oldProtect = 0;
                if (VirtualProtect(curr->iatSlot, sizeof(PROC), PAGE_READWRITE, &oldProtect))
                {
                    PROC current = *(PROC*)curr->iatSlot;
                    if (current == pHook)
                    {
                        // Restore original
                        WriteProcessMemory(GetCurrentProcess(), curr->iatSlot,
                                           &curr->originalProc, sizeof(PROC), NULL);
                        VirtualProtect(curr->iatSlot, sizeof(PROC), oldProtect, &oldProtect);
                        FlushInstructionCache(GetCurrentProcess(), curr->iatSlot, sizeof(PROC));

                        // Remove from list
                        if (prev) prev->next = curr->next;
                        else g_iatHookList = curr->next;
                        HeapFree(GetProcessHeap(), 0, curr);
                        LeaveCriticalSection(&g_iatHookCriticalSection);
                        return;
                    }
                }
            }
            prev = curr;
            curr = curr->next;
        }
    }
    LeaveCriticalSection(&g_iatHookCriticalSection);
}

static void UnhookAllIAT(void)
{
    EnterCriticalSection(&g_iatHookCriticalSection);
    {
        PIAT_HOOK_ENTRY curr = g_iatHookList;
        while (curr)
        {
            PIAT_HOOK_ENTRY next = curr->next;

            DWORD oldProtect = 0;
            if (VirtualProtect(curr->iatSlot, sizeof(PROC), PAGE_READWRITE, &oldProtect))
            {
                WriteProcessMemory(GetCurrentProcess(), curr->iatSlot,
                                   &curr->originalProc, sizeof(PROC), NULL);
                VirtualProtect(curr->iatSlot, sizeof(PROC), oldProtect, &oldProtect);
                FlushInstructionCache(GetCurrentProcess(), curr->iatSlot, sizeof(PROC));
            }

            HeapFree(GetProcessHeap(), 0, curr);
            curr = next;
        }
        g_iatHookList = NULL;
    }
    LeaveCriticalSection(&g_iatHookCriticalSection);
}

// ============================================================
// Hooked LoadLibraryW (matches real signature)
// ============================================================

typedef HMODULE (WINAPI *LoadLibraryW_t)(LPCWSTR lpLibFileName);
static LoadLibraryW_t g_realLoadLibraryW = NULL;

static HMODULE WINAPI HookedLoadLibraryW(LPCWSTR lpLibFileName)
{
    HMODULE hMod = NULL;
    if (g_realLoadLibraryW)
        hMod = g_realLoadLibraryW(lpLibFileName);
    else
        hMod = LoadLibraryW(lpLibFileName);

    return hMod;
}

// ============================================================
// Globals
// ============================================================

static DWORD   g_tlsIndex = TLS_OUT_OF_INDEXES;
static DWORD   g_savedOriginalHookBytes = 0;
static BOOL    g_hookBytesSaved = FALSE;
static DWORD   g_hardwareIdFallback = 0;
static DWORD   g_hookGroups = HOOK_ALL;  // which hook groups are enabled
typedef int (__stdcall *HookFunction)(int, int, int, int, int, int, int, int, int**);
static HookFunction g_originalHookFunction = NULL;

static HANDLE g_globalSyncEvent = NULL;
static HANDLE g_localSyncEvent = NULL;
static HANDLE g_localRpcEvent = NULL;
static HMODULE g_moduleHandle = NULL;

// Trampoline memory (tracked so it can be freed on detach)
static BYTE* g_trampolineMemory = NULL;
static PVOID g_hookedCodeAddress = NULL;
static DWORD g_hookedCodeSize = 0;

// Critical section for thread-safe access to shared buffers
static CRITICAL_SECTION g_hwidCriticalSection;

// Cached HWID read from shared memory — used by API hooks to return spoofed data
static HWID_SHARED_MEM g_cachedHwid = { 0 };
static BOOL g_hwidCached = FALSE;

// Original API pointers (for trampoline / fallback calls)
typedef BOOL (WINAPI *GetVolumeInformationW_t)(
    LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
    LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
    LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize);
static GetVolumeInformationW_t g_realGetVolumeInformationW = NULL;

typedef BOOL (WINAPI *GetVolumeInformationA_t)(
    LPCSTR lpRootPathName, LPSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
    LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
    LPDWORD lpFileSystemFlags, LPSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize);
static GetVolumeInformationA_t g_realGetVolumeInformationA = NULL;

typedef BOOL (WINAPI *GetComputerNameExW_t)(
    COMPUTER_NAME_FORMAT NameType, LPWSTR lpBuffer, LPDWORD lpnSize);
static GetComputerNameExW_t g_realGetComputerNameExW = NULL;

typedef BOOL (WINAPI *GetComputerNameExA_t)(
    COMPUTER_NAME_FORMAT NameType, LPSTR lpBuffer, LPDWORD lpnSize);
static GetComputerNameExA_t g_realGetComputerNameExA = NULL;

// Local minimal adapter struct matching the fields we actually touch from
// IP_ADAPTER_ADDRESSES (avoids dependency on SDK type availability).
typedef struct _MY_IP_ADAPTER_ADDR {
    ULONG Length;
    DWORD IfIndex;
    DWORD OperStatus;
    ULONG PhysicalAddressLength;
    UCHAR PhysicalAddress[8];
} MY_IP_ADAPTER_ADDR, *PMY_IP_ADAPTER_ADDR;

typedef ULONG (WINAPI *GetAdaptersAddresses_t)(
    ULONG Family, ULONG Flags, PVOID Reserved,
    PVOID pAdapterAddresses, PULONG pOutBufLen);
static GetAdaptersAddresses_t g_realGetAdaptersAddresses = NULL;

typedef DWORD (WINAPI *GetAdaptersInfo_t)(
    PIP_ADAPTER_INFO pAdapterInfo, PULONG pOutBufLen);
static GetAdaptersInfo_t g_realGetAdaptersInfo = NULL;

typedef BOOL (WINAPI *DeviceIoControl_t)(
    HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer,
    DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize,
    LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped);
static DeviceIoControl_t g_realDeviceIoControl = NULL;

typedef UINT (WINAPI *GetSystemFirmwareTable_t)(
    DWORD FirmwareTableProvider,
    DWORD FirmwareTableID,
    PVOID pFirmwareTableBuffer,
    DWORD BufferSize);
static GetSystemFirmwareTable_t g_realGetSystemFirmwareTable = NULL;

// Firmware table provider IDs (matching Windows SDK FirmwareTableProvider_* multichar constants)
#ifndef FirmwareTableProvider_ACPI
#define FirmwareTableProvider_ACPI  'ACPI'
#endif
#ifndef FirmwareTableProvider_RSMB
#define FirmwareTableProvider_RSMB  'RSMB'
#endif

// ============================================================
// Additional HWID API hooks: GetProcAddress, RegQueryValueEx, CoCreateInstance
// ============================================================

// GetProcAddress interception — when the target resolves hardware APIs
// dynamically via GetProcAddress, return our hook stubs instead.
typedef FARPROC (WINAPI *GetProcAddress_t)(
    HMODULE hModule,
    LPCSTR  lpProcName);
static GetProcAddress_t g_realGetProcAddress = NULL;

// Registry HWID queries — hook RegQueryValueExW/A to spoof values
// read from HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 etc.
typedef LONG (WINAPI *RegQueryValueExW_t)(
    HKEY    hKey,
    LPCWSTR lpValueName,
    LPDWORD lpReserved,
    LPDWORD lpType,
    LPBYTE  lpData,
    LPDWORD lpcbData);
static RegQueryValueExW_t g_realRegQueryValueExW = NULL;

typedef LONG (WINAPI *RegQueryValueExA_t)(
    HKEY    hKey,
    LPCSTR  lpValueName,
    LPDWORD lpReserved,
    LPDWORD lpType,
    LPBYTE  lpData,
    LPDWORD lpcbData);
static RegQueryValueExA_t g_realRegQueryValueExA = NULL;

// CoCreateInstance — intercept WMI/COM object creation for hardware enumeration.
typedef HRESULT (WINAPI *CoCreateInstance_t)(
    REFCLSID rclsid,
    LPUNKNOWN pUnkOuter,
    DWORD dwClsContext,
    REFIID riid,
    LPVOID* ppv);
static CoCreateInstance_t g_realCoCreateInstance = NULL;

// Known HWID registry value names we spoof
static const WCHAR* g_hwidRegValues[] = {
    L"ProcessorNameString",
    L"Identifier",
    L"ComponentName",
    L"BIOSVendor",
    L"BIOSVersion",
    L"BaseBoardManufacturer",
    L"BaseBoardProduct",
    L"SystemManufacturer",
    L"SystemProductName",
    L"SystemSerialNumber",
    NULL
};

// Known HWID registry key prefixes (partial match)
static const WCHAR* g_hwidRegKeyPrefixes[] = {
    L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor",
    L"HARDWARE\\DESCRIPTION\\System\\SystemBios",
    L"HARDWARE\\DESCRIPTION\\System\\VideoBios",
    L"HARDWARE\\DEVICEMAP\\Scsi",
    NULL
};

// ============================================================
// PEB access helpers (x86)
// ============================================================

typedef struct txdhg_PEB_LDR_DATA {
    BYTE       Reserved1[8];
    PVOID      Reserved2[3];
    LIST_ENTRY InLoadOrderModuleList;
} txdhg_PEB_LDR_DATA, *Ptxdhg_PEB_LDR_DATA;

typedef struct txdhg_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY      InLoadOrderLinks;
    PVOID           Reserved1[2];
    PVOID           Reserved2[2];
    PVOID           DllBase;
    PVOID           EntryPoint;
    PVOID           Reserved3;
    UNICODE_STRING  FullDllName;
    UNICODE_STRING  BaseDllName;
} txdhg_LDR_DATA_TABLE_ENTRY, *Ptxdhg_LDR_DATA_TABLE_ENTRY;

typedef struct txdhg_PEB {
    BYTE                          Reserved1[2];
    BYTE                          BeingDebugged;
    BYTE                          Reserved2[1];
    PVOID                         Reserved3[2];
    Ptxdhg_PEB_LDR_DATA           Ldr;
} txdhg_PEB, *Ptxdhg_PEB;

#if defined(_M_IX86)
#define GET_PEB() ((Ptxdhg_PEB)__readfsdword(0x30))
#else
#define GET_PEB() NULL
#endif

// ============================================================
// Forward declarations
// ============================================================

static DWORD WINAPI PayloadWorkerThread(LPVOID lpParam);
static int  __stdcall InitializePayload(HMODULE module, int reserved1, int reserved2);
static void __stdcall InitializeRuntime(void);
static BOOL __stdcall InstallImportHook(void);
static void __stdcall InstallTrampoline(void);
static int  __stdcall HookedFunction(int a1, int a2, int a3, int a4, int a5,
                                     int a6, int a7, int a8, int** a9);
static char* DetectHardwareIdSpoof(void* context, int reserved, DWORD* input, DWORD* output,
                                     int a5, void* a6, int a7, int a8, int a9);
static int  __stdcall CopyRuntimeString(int a1, void* a2, size_t* a3);
static int  __stdcall ReplacementHook(int a1, int a2, wchar_t* a3, int a4, int a5, int a6);
static void ReadHwidSharedMemory(void);
static DWORD DetermineHookGroups(void);
static BOOL HookHostAPIsByGroups(HMODULE hHostModule, DWORD groups);

// ---- Debug log to file (no CRT, safe in DllMain) ----
static void DebugLogToFile(const WCHAR* line)
{
    // Always send to debugger first (bypasses file permission/AV issues)
    OutputDebugStringW(line);
    OutputDebugStringW(L"\r\n");

    // Try hardcoded public directory first (always writable), then temp, then cwd
    static const WCHAR* paths[] = {
        L"C:\\Users\\Public\\txdhg_debug.log",
        L"C:\\Windows\\Temp\\txdhg_debug.log",
        L".\\txdhg_debug.log",
        NULL
    };

    for (int i = 0; paths[i]; i++)
    {
        HANDLE hFile = CreateFileW(paths[i], GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE)
        {
            SetFilePointer(hFile, 0, NULL, FILE_END);
            DWORD written = 0;
            WriteFile(hFile, line, (DWORD)(lstrlenW(line) * sizeof(WCHAR)), &written, NULL);
            WCHAR nl[] = L"\r\n";
            WriteFile(hFile, nl, 4, &written, NULL);
            CloseHandle(hFile);
            return; // Success
        }
    }
}

static void DebugLogDword(const WCHAR* label, DWORD val)
{
    // Safe manual format: label=XXXXXXXX (max ~20 + label)
    WCHAR buf[128];
    size_t labelLen = label ? lstrlenW(label) : 0;
    if (labelLen + 12 >= 120) return;
    if (label) wcscpy(buf, label);
    buf[labelLen] = L'=';
    // Write 8 hex digits
    for (int i = 7; i >= 0; i--)
    {
        DWORD nib = (val >> (i * 4)) & 0xF;
        buf[labelLen + 1 + (7 - i)] = (WCHAR)(nib < 10 ? L'0' + nib : L'A' + nib - 10);
    }
    buf[labelLen + 9] = L'\0';
    DebugLogToFile(buf);
}

static void DebugLogStr(const WCHAR* label, const WCHAR* msg)
{
    WCHAR buf[512];
    size_t labelLen = label ? lstrlenW(label) : 0;
    const WCHAR* m = msg ? msg : L"(null)";
    size_t msgLen = lstrlenW(m);

    if (labelLen + msgLen + 2 >= 510) return;

    if (label) wcscpy(buf, label);
    buf[labelLen] = L'=';
    wcscpy(buf + labelLen + 1, m);
    DebugLogToFile(buf);
}

// --- CPUID trap (CpuidTrap.cpp) ---------------------------------
// Links the shared HWID cache to the CPUID trapper and installs/removes it.
extern "C" {
    void WINAPI CpuidTrapSetCache(HWID_SHARED_MEM* pCache, BOOL* pCached);
    BOOL WINAPI InstallCpuidTrap(void);
    BOOL WINAPI InstallCpuidTrapOnAllThreads(void);
    void  WINAPI UninstallCpuidTrap(void);
}
// -----------------------------------------------------------------

// Proper vectored exception handler with correct signature
static LONG WINAPI VectoredExceptionHandler(PEXCEPTION_POINTERS ExceptionInfo);

// Exported API: host process calls this via GetProcAddress to read HWID
extern "C" {
    HWID_API BOOL __cdecl GetHwidData(PHWID_SHARED_MEM pOut, DWORD outSize);
    HWID_API BOOL __cdecl GetHwidSharedName(DWORD index, LPWSTR outName, DWORD outNameSize);
}

// ============================================================
// DllMain — minimal work only
// ============================================================

// Forward declaration — HookedGetVolumeInformationW is defined later in this file
static BOOL WINAPI HookedGetVolumeInformationW(
    LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
    LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
    LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize);

extern "C" BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID lpReserved)
{
    switch (dwReason)
    {
    case DLL_PROCESS_ATTACH:
    {
        DisableThreadLibraryCalls(hInstance);
        g_moduleHandle = hInstance;

        // Initialize critical sections early
        InitializeCriticalSection(&g_hwidCriticalSection);
        InitializeCriticalSection(&g_iatHookCriticalSection);

        // Initialize TLS
        InitializeRuntime();

        DebugLogStr(L"DLLMAIN", L"PROCESS_ATTACH");

        // Read HWID shared memory BEFORE installing hooks, so hooks
        // have cached spoofed data to return.
        ReadHwidSharedMemory();
        DebugLogDword(L"HWID_CACHED", g_hwidCached ? 1 : 0);

        // Decide which hook groups to enable and install IAT hooks
        // SYNCHRONOUSLY before DllMain returns. This guarantees the
        // hooks are in place when LoadLibraryW returns to the injector,
        // eliminating the async race where the target's main thread
        // could call a hooked API before the worker thread installed it.
        g_hookGroups = DetermineHookGroups();
        DebugLogDword(L"HOOK_GROUPS", g_hookGroups);
        HookHostAPIsByGroups(NULL, g_hookGroups);

        // ---- Hook verification: confirm GetVolumeInformationW IAT slot was patched
        // Check the host EXE's IAT (not kernel32.dll's own exports).
        {
            HMODULE hHostExe = GetModuleHandleW(NULL);
            PROC pSlot = NULL;
            if (hHostExe)
                pSlot = (PROC)GetIATEntryAddressEx(hHostExe, "kernel32.dll", "GetVolumeInformationW");
            DebugLogDword(L"GETVOLW_IAT_SLOT", pSlot ? (DWORD)pSlot : 0);
            DebugLogDword(L"GETVOLW_HOOKED", pSlot == (PROC)HookedGetVolumeInformationW ? 1 : 0);
        }

        // Create + signal the sync event BEFORE LoadLibraryW returns to the
        // injector, so Writer's OpenEvent poll succeeds immediately and the
        // target is only resumed after hooks are installed (fixes the async
        // race where the target's main thread ran before hooks were ready).
        {
            DWORD current_pid = GetCurrentProcessId();
            wchar_t evtName[MAX_PATH];
            wsprintfW(evtName,
                      L"Global\\MS_EVT_SYNC_%08lx", current_pid ^ XOR_KEY);
            g_globalSyncEvent = CreateEventW(NULL, TRUE, FALSE, evtName);
            DebugLogDword(L"SYNC_EVENT", g_globalSyncEvent ? 1 : 0);
            if (g_globalSyncEvent)
                SetEvent(g_globalSyncEvent);
        }

        // Create worker thread for the remaining heavy init
        // (CPUID trap, trampoline, VEH, etc.) — these do not
        // affect hook interception and can run asynchronously.
        HANDLE hWorker = CreateThread(NULL, 0, PayloadWorkerThread, hInstance, 0, NULL);
        if (hWorker)
            CloseHandle(hWorker);

        return TRUE;
    }

    case DLL_PROCESS_DETACH:
    {

        // Remove all IAT hooks
        UnhookAllIAT();

        // Uninstall CPUID trap (remove VEH)
        UninstallCpuidTrap();

        // Cleanup trampoline memory
        if (g_trampolineMemory)
        {
            VirtualFree(g_trampolineMemory, 0, MEM_RELEASE);
            g_trampolineMemory = NULL;
        }

        // Cleanup events
        if (g_globalSyncEvent) { CloseHandle(g_globalSyncEvent); g_globalSyncEvent = NULL; }
        if (g_localSyncEvent)  { CloseHandle(g_localSyncEvent);  g_localSyncEvent = NULL; }
        if (g_localRpcEvent)   { CloseHandle(g_localRpcEvent);   g_localRpcEvent = NULL; }

        // Delete critical sections
        DeleteCriticalSection(&g_hwidCriticalSection);
        DeleteCriticalSection(&g_iatHookCriticalSection);

        // Reset TLS
        if (g_tlsIndex != TLS_OUT_OF_INDEXES)
        {
            TlsFree(g_tlsIndex);
            g_tlsIndex = TLS_OUT_OF_INDEXES;
        }

        break;
    }

    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
        break;
    }
    return TRUE;
}

// ============================================================
// Worker thread — performs heavy initialization safely
// ============================================================

static DWORD WINAPI PayloadWorkerThread(LPVOID lpParam)
{
    HMODULE hInst = (HMODULE)lpParam;
    InitializePayload(hInst, 0, 0);
    return 0;
}

static void __stdcall InitializeRuntime(void)
{
    // Allocate a TLS slot for the hook-guard mechanism
    g_tlsIndex = TlsAlloc();
    if (g_tlsIndex == TLS_OUT_OF_INDEXES)
        g_tlsIndex = TLS_OUT_OF_INDEXES;
}

// ============================================================
// Module name matching
// ============================================================

static BOOL IsModuleNameMatch(const wchar_t* module_name, const wchar_t* target)
{
    if (!module_name || !target) return FALSE;
    return (lstrcmpiW(module_name, target) == 0);
}

// Target process name list
static const wchar_t* g_target_list[] =
{
    L"FenixToolPro.exe",
    L"PandoraTool.exe",
    L"TSM-PRO-Edition.exe",
    L"DFT_Pro.exe",
    L"Maintenance.exe",
    L"OumseGsmToolPro.exe",
    L"UnlockTool.exe",
    L"TurboServiceMobile.exe",
    L"FT_Pro.exe",
    L"SpdTestGui.exe",
    NULL
};

// ============================================================
// Conditional hook group selection
// ============================================================
// Decides which hook groups to enable. Priority:
//   1. Environment variable IDIGS_HOOK_GROUPS (hex bitmask) — highest priority
//   2. Shared-memory config flag (first DWORD of SHARED_MAP_NAME)
//   3. Process-name gating — if not in g_target_list, hook nothing
// ============================================================

// Simple hex char -> nibble converter (replaces wcstoul for hex parsing)
static BYTE HexCharToNibble(WCHAR c)
{
    if (c >= L'0' && c <= L'9') return (BYTE)(c - L'0');
    if (c >= L'A' && c <= L'F') return (BYTE)(c - L'A' + 10);
    if (c >= L'a' && c <= L'f') return (BYTE)(c - L'a' + 10);
    return 0;
}

// Parse a null-terminated hex string (e.g. L"0x07" or L"7") into a DWORD.
// Replaces wcstoul(buf, NULL, 16) to avoid CRT dependency.
static DWORD ParseHexDword(LPCWSTR buf)
{
    DWORD val = 0;
    BOOL started = FALSE;
    for (int i = 0; buf && buf[i]; i++)
    {
        WCHAR c = buf[i];
        if (c == L'0' && !started && buf[i + 1] == L'x') { i++; continue; } // skip 0x prefix
        BYTE nib = HexCharToNibble(c);
        if (nib == 0 && c != L'0') continue; // skip non-hex
        val = (val << 4) | nib;
        started = TRUE;
    }
    return started ? val : 0;
}

// Parse two hex chars (e.g. L"0A") into a byte.
static BYTE ParseHexByte(LPCWSTR hex)
{
    return (BYTE)((HexCharToNibble(hex[0]) << 4) | HexCharToNibble(hex[1]));
}

static DWORD DetermineHookGroups(void)
{
    DWORD groups = HOOK_ALL;
    BOOL explicitConfig = FALSE;

    // 1. Environment variable override
    wchar_t envBuf[64] = { 0 };
    DWORD envLen = GetEnvironmentVariableW(L"IDIGS_HOOK_GROUPS", envBuf, 64);
    if (envLen > 0 && envLen < 64)
    {
        groups = ParseHexDword(envBuf);
        explicitConfig = TRUE;
        DebugLogDword(L"HOOK_SRC_ENV", groups);
        return groups;
    }

    // 2. Shared-memory config flag (writer component sets the mask)
    HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, SHARED_MAP_NAME);
    DebugLogDword(L"HOOK_SHARED_MAP_OPEN", hMap ? 1 : 0);
    if (hMap)
    {
        LPVOID pView = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 4096);
        if (pView)
        {
            DWORD configFlags = *(DWORD*)pView;
            DebugLogDword(L"HOOK_SHARED_CONFIG", configFlags);
            if (configFlags != 0)
            {
                groups = configFlags;
                explicitConfig = TRUE;
            }
            UnmapViewOfFile(pView);
        }
        CloseHandle(hMap);
    }

    // 3. Process-name gating: only apply as default when no explicit config.
    //    If the user (or Writer) explicitly set hook groups via shared memory
    //  or env var, respect that — don't override to HOOK_NONE.
    if (!explicitConfig)
    {
        wchar_t exeName[MAX_PATH] = { 0 };
        GetModuleFileNameW(NULL, exeName, MAX_PATH);
        const wchar_t* slash = txdhg_wcsrchr(exeName, L'\\');
        const wchar_t* baseName = slash ? slash + 1 : exeName;

        BOOL isTarget = FALSE;
        for (int i = 0; g_target_list[i]; i++)
        {
            if (lstrcmpiW(baseName, g_target_list[i]) == 0)
            {
                isTarget = TRUE;
                break;
            }
        }

        if (!isTarget)
            groups = HOOK_NONE;
    }

    return groups;
}

// ============================================================
// PEB traversal with SEH protection
// ============================================================

static BOOL WalkPEBForTarget(void)
{
    Ptxdhg_PEB peb = GET_PEB();
    if (!peb || !peb->Ldr)
        return FALSE;

    Ptxdhg_PEB_LDR_DATA ldr = peb->Ldr;
    PLIST_ENTRY head = &ldr->InLoadOrderModuleList;
    PLIST_ENTRY flink = head->Flink;

    while (flink && flink != head)
    {
        Ptxdhg_LDR_DATA_TABLE_ENTRY entry = (Ptxdhg_LDR_DATA_TABLE_ENTRY)flink;
        if (!entry)
            break;
        flink = entry->InLoadOrderLinks.Flink;

        if (entry->BaseDllName.Buffer && entry->BaseDllName.Length > 0)
        {
            wchar_t name[MAX_TARGET_NAME_LEN] = { 0 };
            size_t copy_len = entry->BaseDllName.Length / sizeof(wchar_t);
            if (copy_len >= MAX_TARGET_NAME_LEN)
                copy_len = MAX_TARGET_NAME_LEN - 1;
            memcpy(name, entry->BaseDllName.Buffer, copy_len * sizeof(wchar_t));

            for (int i = 0; g_target_list[i]; i++)
            {
                if (IsModuleNameMatch(name, g_target_list[i]))
                {
                    break;
                }
            }
        }
    }
    return TRUE;
}

// ============================================================
// Read HWID shared memory sections created by target application
// ============================================================

static void ReadHwidSharedMemory(void)
{
    for (int i = 0; i < HWID_SHARED_NAMES_COUNT; i++)
    {
        HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, g_hwidSharedNames[i]);
        if (!hMap)
        {
            continue;
        }

        PHWID_SHARED_MEM pHwid = (PHWID_SHARED_MEM)MapViewOfFile(
            hMap, FILE_MAP_READ, 0, 0, sizeof(HWID_SHARED_MEM));
        if (!pHwid)
        {
            CloseHandle(hMap);
            continue;
        }

        // Validate magic number before trusting the spoofed data
        if (pHwid->Magic == 0x55465852)
        {
            EnterCriticalSection(&g_hwidCriticalSection);
            memcpy(&g_cachedHwid, pHwid, sizeof(HWID_SHARED_MEM));
            g_hwidCached = TRUE;
            LeaveCriticalSection(&g_hwidCriticalSection);
        }

        UnmapViewOfFile(pHwid);
        CloseHandle(hMap);

        if (g_hwidCached)
            break;  // Found valid spoofed data — stop searching
    }
}

// ============================================================
// Exported API — host process reads HWID from shared memory only
// ============================================================

extern "C" {

HWID_API BOOL __cdecl GetHwidData(PHWID_SHARED_MEM pOut, DWORD outSize)
{
    if (!pOut || outSize < sizeof(HWID_SHARED_MEM))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    // Try each shared memory section until one succeeds
    for (int i = 0; i < HWID_SHARED_NAMES_COUNT; i++)
    {
        HANDLE hMap = OpenFileMappingW(FILE_MAP_READ, FALSE, g_hwidSharedNames[i]);
        if (!hMap)
            continue;

        PHWID_SHARED_MEM pHwid = (PHWID_SHARED_MEM)MapViewOfFile(
            hMap, FILE_MAP_READ, 0, 0, sizeof(HWID_SHARED_MEM));
        if (!pHwid)
        {
            CloseHandle(hMap);
            continue;
        }

        // Copy the HWID struct to caller's buffer
        memcpy(pOut, pHwid, sizeof(HWID_SHARED_MEM));

        UnmapViewOfFile(pHwid);
        CloseHandle(hMap);

        return TRUE;
    }

    SetLastError(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

HWID_API BOOL __cdecl GetHwidSharedName(DWORD index, LPWSTR outName, DWORD outNameSize)
{
    if (!outName || outNameSize == 0 || index >= HWID_SHARED_NAMES_COUNT)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    size_t len = lstrlenW(g_hwidSharedNames[index]);
    if (len + 1 > outNameSize)
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    lstrcpyW(outName, g_hwidSharedNames[index]);
    return TRUE;
}

} // extern "C"

// ============================================================
// HWID API Hooks — force host to return shared-memory HWID
// ============================================================

static BOOL WINAPI HookedGetVolumeInformationW(
    LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
    LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
    LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize)
{
    // Let the real API handle everything except volume serial
    BOOL result = g_realGetVolumeInformationW ?
        g_realGetVolumeInformationW(lpRootPathName, lpVolumeNameBuffer, nVolumeNameSize,
            lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags,
            lpFileSystemNameBuffer, nFileSystemNameSize) :
        GetVolumeInformationW(lpRootPathName, lpVolumeNameBuffer, nVolumeNameSize,
            lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags,
            lpFileSystemNameBuffer, nFileSystemNameSize);

    // Return spoofed volume serial from shared memory if available,
    // otherwise leave the real API's result untouched.
    if (g_hwidCached && lpVolumeSerialNumber)
        *lpVolumeSerialNumber = g_cachedHwid.Volume_Serial;

    return result;
}

static BOOL WINAPI HookedGetVolumeInformationA(
    LPCSTR lpRootPathName, LPSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
    LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
    LPDWORD lpFileSystemFlags, LPSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize)
{
    BOOL result = g_realGetVolumeInformationA ?
        g_realGetVolumeInformationA(lpRootPathName, lpVolumeNameBuffer, nVolumeNameSize,
            lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags,
            lpFileSystemNameBuffer, nFileSystemNameSize) :
        GetVolumeInformationA(lpRootPathName, lpVolumeNameBuffer, nVolumeNameSize,
            lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags,
            lpFileSystemNameBuffer, nFileSystemNameSize);

    if (g_hwidCached && lpVolumeSerialNumber)
        *lpVolumeSerialNumber = g_cachedHwid.Volume_Serial;

    return result;
}

static BOOL WINAPI HookedGetComputerNameExW(
    COMPUTER_NAME_FORMAT NameType, LPWSTR lpBuffer, LPDWORD lpnSize)
{
    if (!g_hwidCached || !lpnSize)
    {
        return g_realGetComputerNameExW ?
            g_realGetComputerNameExW(NameType, lpBuffer, lpnSize) :
            GetComputerNameExW(NameType, lpBuffer, lpnSize);
    }

    // Return Host_Name_1 or Host_Name_2 depending on request
    const WCHAR* source = NULL;
    if (NameType == ComputerNameDnsHostname ||
        NameType == ComputerNameDnsDomain ||
        NameType == ComputerNamePhysicalDnsHostname ||
        NameType == ComputerNamePhysicalDnsDomain)
        source = g_cachedHwid.Host_Name_2;
    else
        source = g_cachedHwid.Host_Name_1;

    if (!source)
        source = g_cachedHwid.Host_Name_1;

    size_t sourceLen = lstrlenW(source);
    if (!lpBuffer)
    {
        *lpnSize = (DWORD)(sourceLen + 1);
        return TRUE;
    }

    if (*lpnSize < (DWORD)(sourceLen + 1))
    {
        *lpnSize = (DWORD)(sourceLen + 1);
        SetLastError(ERROR_MORE_DATA);
        return FALSE;
    }

    lstrcpyW(lpBuffer, source);
    *lpnSize = (DWORD)sourceLen;
    return TRUE;
}

static BOOL WINAPI HookedGetComputerNameExA(
    COMPUTER_NAME_FORMAT NameType, LPSTR lpBuffer, LPDWORD lpnSize)
{
    if (!g_hwidCached || !lpnSize)
    {
        return g_realGetComputerNameExA ?
            g_realGetComputerNameExA(NameType, lpBuffer, lpnSize) :
            GetComputerNameExA(NameType, lpBuffer, lpnSize);
    }

    // Pick the right wide hostname from shared memory, then convert to ANSI
    const WCHAR* wSource = NULL;
    if (NameType == ComputerNameDnsHostname ||
        NameType == ComputerNameDnsDomain ||
        NameType == ComputerNamePhysicalDnsHostname ||
        NameType == ComputerNamePhysicalDnsDomain)
        wSource = g_cachedHwid.Host_Name_2;
    else
        wSource = g_cachedHwid.Host_Name_1;

    if (!wSource || !wSource[0])
        wSource = g_cachedHwid.Host_Name_1;

    // Convert wide hostname to ANSI using the system code page
    char ansiBuf[256] = { 0 };
    int ansiLen = WideCharToMultiByte(CP_ACP, 0, wSource, -1, ansiBuf,
                                      (int)sizeof(ansiBuf) - 1, NULL, NULL);
    if (ansiLen <= 0)
    {
        return g_realGetComputerNameExA ?
            g_realGetComputerNameExA(NameType, lpBuffer, lpnSize) :
            GetComputerNameExA(NameType, lpBuffer, lpnSize);
    }

    size_t sourceLen = (size_t)ansiLen - 1; // exclude null terminator
    if (!lpBuffer)
    {
        *lpnSize = (DWORD)(sourceLen + 1);
        return TRUE;
    }

    if (*lpnSize < (DWORD)(sourceLen + 1))
    {
        *lpnSize = (DWORD)(sourceLen + 1);
        SetLastError(ERROR_MORE_DATA);
        return FALSE;
    }

    lstrcpyA(lpBuffer, ansiBuf);
    *lpnSize = (DWORD)sourceLen;
    return TRUE;
}

static ULONG WINAPI HookedGetAdaptersAddresses(
    ULONG Family, ULONG Flags, PVOID Reserved,
    PVOID pAdapterAddresses, PULONG pOutBufLen)
{
    if (!g_hwidCached || !pOutBufLen)
    {
        return g_realGetAdaptersAddresses ?
            g_realGetAdaptersAddresses(Family, Flags, Reserved, pAdapterAddresses, pOutBufLen) :
            ERROR_NOT_SUPPORTED;
    }

    // If caller just wants size, return a small buffer requirement
    if (!pAdapterAddresses)
    {
        *pOutBufLen = sizeof(MY_IP_ADAPTER_ADDR);
        return ERROR_BUFFER_OVERFLOW;
    }

    PMY_IP_ADAPTER_ADDR pAdapter = (PMY_IP_ADAPTER_ADDR)pAdapterAddresses;

    // Build a single fake adapter entry with the cached MAC
    ULONG ret = ERROR_SUCCESS;
    if (pAdapter && pOutBufLen && *pOutBufLen > 0)
    {
        RtlZeroMemory(pAdapter, *pOutBufLen);
        pAdapter->Length = sizeof(MY_IP_ADAPTER_ADDR);
        pAdapter->IfIndex = 1;
        pAdapter->OperStatus = 1; // IfOperStatusUp

        // Parse MAC from cached string (format: 00:1A:2B:3C:4D:5E)
        UCHAR mac[8] = { 0 };
        const WCHAR* macStr = g_cachedHwid.MAC_Address;
        if (macStr)
        {
            for (int i = 0; i < 6 && macStr[i * 3]; i++)
            {
                WCHAR hex[3] = { macStr[i * 3], macStr[i * 3 + 1], 0 };
                mac[i] = (UCHAR)ParseHexByte(hex);
            }
        }
        pAdapter->PhysicalAddressLength = 6;
        memcpy(pAdapter->PhysicalAddress, mac, 6);
    }
    else
    {
        ret = ERROR_INVALID_PARAMETER;
    }

    return ret;
}

static DWORD WINAPI HookedGetAdaptersInfo(
    PIP_ADAPTER_INFO pAdapterInfo, PULONG pOutBufLen)
{
    if (!g_hwidCached || !pOutBufLen)
    {
        return g_realGetAdaptersInfo ?
            g_realGetAdaptersInfo(pAdapterInfo, pOutBufLen) :
            ERROR_NOT_SUPPORTED;
    }

    if (!pAdapterInfo)
    {
        *pOutBufLen = sizeof(IP_ADAPTER_INFO);
        return ERROR_BUFFER_OVERFLOW;
    }

    {
        RtlZeroMemory(pAdapterInfo, *pOutBufLen);
        pAdapterInfo->ComboIndex = 1;
        pAdapterInfo->Type = IF_TYPE_ETHERNET_CSMACD; // 6
        pAdapterInfo->AddressLength = 6;

        const WCHAR* macStr = g_cachedHwid.MAC_Address;
        if (macStr)
        {
            for (int i = 0; i < 6 && macStr[i * 3]; i++)
            {
                WCHAR hex[3] = { macStr[i * 3], macStr[i * 3 + 1], 0 };
                pAdapterInfo->Address[i] = (BYTE)ParseHexByte(hex);
            }
        }

        // Copy hostname as adapter name
        wchar_t* desc = g_cachedHwid.Host_Name_1;
        size_t descLen = desc ? lstrlenW(desc) : 0;
        if (desc && descLen < sizeof(pAdapterInfo->Description) / sizeof(WCHAR))
            memcpy(pAdapterInfo->Description, desc, (descLen + 1) * sizeof(WCHAR));
    }

    return ERROR_SUCCESS;
}

static BOOL WINAPI HookedDeviceIoControl(
    HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer,
    DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize,
    LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped)
{
    // Only intercept storage serial queries; pass everything else through
    if (g_hwidCached &&
        dwIoControlCode == IOCTL_STORAGE_QUERY_PROPERTY &&
        lpOutBuffer && nOutBufferSize >= sizeof(STORAGE_DEVICE_DESCRIPTOR) &&
        lpBytesReturned)
    {
        PSTORAGE_PROPERTY_QUERY pQuery = (PSTORAGE_PROPERTY_QUERY)lpInBuffer;
        if (pQuery && pQuery->PropertyId == StorageDeviceProperty &&
            pQuery->QueryType == PropertyStandardQuery)
        {
            {
                RtlZeroMemory(lpOutBuffer, nOutBufferSize);
                PSTORAGE_DEVICE_DESCRIPTOR pDesc = (PSTORAGE_DEVICE_DESCRIPTOR)lpOutBuffer;
                pDesc->Version = sizeof(STORAGE_DEVICE_DESCRIPTOR);
                pDesc->Size = sizeof(STORAGE_DEVICE_DESCRIPTOR);

                // Write disk serial into the descriptor's raw buffer area
                // SerialNumberOffset is relative to the start of the descriptor
                size_t serialLen = lstrlenW(g_cachedHwid.Disk_Serial);
                if (serialLen > 0 && nOutBufferSize > sizeof(STORAGE_DEVICE_DESCRIPTOR) + serialLen * 2)
                {
                    pDesc->SerialNumberOffset = (ULONG)sizeof(STORAGE_DEVICE_DESCRIPTOR);
                    PWCHAR serialDest = (PWCHAR)((BYTE*)lpOutBuffer + pDesc->SerialNumberOffset);
                    memcpy(serialDest, g_cachedHwid.Disk_Serial, serialLen * sizeof(WCHAR));
                    serialDest[serialLen] = L'\0';
                }

                *lpBytesReturned = sizeof(STORAGE_DEVICE_DESCRIPTOR);
                return TRUE;
            }
        }
    }

    return g_realDeviceIoControl ?
        g_realDeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
            lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped) :
        DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize,
            lpOutBuffer, nOutBufferSize, lpBytesReturned, lpOverlapped);
}

static UINT WINAPI HookedGetSystemFirmwareTable(
    DWORD FirmwareTableProvider,
    DWORD FirmwareTableID,
    PVOID pFirmwareTableBuffer,
    DWORD BufferSize)
{
    // Forward size queries and non-cached calls to the real API
    if (!g_hwidCached || !pFirmwareTableBuffer)
    {
        return g_realGetSystemFirmwareTable ?
            g_realGetSystemFirmwareTable(FirmwareTableProvider, FirmwareTableID,
                pFirmwareTableBuffer, BufferSize) :
            GetSystemFirmwareTable(FirmwareTableProvider, FirmwareTableID,
                pFirmwareTableBuffer, BufferSize);
    }

    // RSMB = SMBIOS table -> spoof SMBIOS_UUID
    if (FirmwareTableProvider == FirmwareTableProvider_RSMB)
    {
        const WCHAR* uuid = g_cachedHwid.SMBIOS_UUID;
        if (uuid && uuid[0] != L'\0')
        {
            size_t uuidBytes = lstrlenW(uuid) * sizeof(WCHAR);
            if (uuidBytes <= BufferSize)
            {
                memcpy(pFirmwareTableBuffer, uuid, uuidBytes);
                return (UINT)uuidBytes;
            }
            // Buffer too small — report required size
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return (UINT)uuidBytes;
        }
    }

    // ACPI table -> spoof BIOS / Baseboard / System info
    if (FirmwareTableProvider == FirmwareTableProvider_ACPI)
    {
        WCHAR combined[256] = { 0 };
        int written = wsprintfW(combined,
            L"BIOS_Vendor:%s|BIOS_Version:%s|Baseboard_Manufacturer:%s|"
            L"Baseboard_Product:%s|Baseboard_Serial:%s|System_Manufacturer:%s|"
            L"System_Product:%s|System_Serial:%s",
            g_cachedHwid.BIOS_Vendor, g_cachedHwid.BIOS_Version,
            g_cachedHwid.Baseboard_Manufacturer, g_cachedHwid.Baseboard_Product,
            g_cachedHwid.Baseboard_Serial, g_cachedHwid.System_Manufacturer,
            g_cachedHwid.System_Product, g_cachedHwid.System_Serial);

        if (written > 0)
        {
            size_t combinedBytes = (size_t)written * sizeof(WCHAR);
            if (combinedBytes <= BufferSize)
            {
                memcpy(pFirmwareTableBuffer, combined, combinedBytes);
                return (UINT)combinedBytes;
            }
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return (UINT)combinedBytes;
        }
    }

    return g_realGetSystemFirmwareTable ?
        g_realGetSystemFirmwareTable(FirmwareTableProvider, FirmwareTableID,
            pFirmwareTableBuffer, BufferSize) :
        GetSystemFirmwareTable(FirmwareTableProvider, FirmwareTableID,
            pFirmwareTableBuffer, BufferSize);
}

// ============================================================
// HookedGetProcAddress — return hook stubs for dynamic API resolution
// ============================================================

// Forward declarations — these functions are defined later in this file.
static LONG WINAPI HookedRegQueryValueExW(HKEY hKey, LPCWSTR lpValueName,
    LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
static LONG WINAPI HookedRegQueryValueExA(HKEY hKey, LPCSTR lpValueName,
    LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
static HRESULT WINAPI HookedCoCreateInstance(REFCLSID rclsid, LPUNKNOWN pUnkOuter,
    DWORD dwClsContext, REFIID riid, LPVOID* ppv);

static FARPROC WINAPI HookedGetProcAddress(HMODULE hModule, LPCSTR lpProcName)
{
    // Let the real GetProcAddress resolve the address first
    FARPROC pReal = g_realGetProcAddress ?
        g_realGetProcAddress(hModule, lpProcName) :
        GetProcAddress(hModule, lpProcName);

    if (!pReal || !lpProcName)
        return pReal;

    // If the target is dynamically resolving a hardware API we hook,
    // return our hook address instead of the real one.
    // We check by module name to avoid hooking unrelated modules.
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE hAdvapi32 = GetModuleHandleW(L"advapi32.dll");
    HMODULE hOle32 = GetModuleHandleW(L"ole32.dll");

    if (hModule == hKernel32)
    {
        if (lstrcmpA(lpProcName, "GetVolumeInformationW") == 0)
            return (FARPROC)HookedGetVolumeInformationW;
        if (lstrcmpA(lpProcName, "GetVolumeInformationA") == 0)
            return (FARPROC)HookedGetVolumeInformationA;
        if (lstrcmpA(lpProcName, "GetComputerNameExW") == 0)
            return (FARPROC)HookedGetComputerNameExW;
        if (lstrcmpA(lpProcName, "GetComputerNameExA") == 0)
            return (FARPROC)HookedGetComputerNameExA;
        if (lstrcmpA(lpProcName, "DeviceIoControl") == 0)
            return (FARPROC)HookedDeviceIoControl;
        if (lstrcmpA(lpProcName, "GetSystemFirmwareTable") == 0)
            return (FARPROC)HookedGetSystemFirmwareTable;
    }

    if (hModule == hAdvapi32)
    {
        if (lstrcmpA(lpProcName, "RegQueryValueExW") == 0)
            return (FARPROC)HookedRegQueryValueExW;
        if (lstrcmpA(lpProcName, "RegQueryValueExA") == 0)
            return (FARPROC)HookedRegQueryValueExA;
    }

    if (hModule == hOle32)
    {
        if (lstrcmpA(lpProcName, "CoCreateInstance") == 0)
            return (FARPROC)HookedCoCreateInstance;
    }

    return pReal;
}

// ============================================================
// HookedRegQueryValueExW — spoof registry HWID values
// ============================================================

static BOOL IsHwidRegistryKey(HKEY hKey, LPCWSTR lpValueName)
{
    // Check if the value name is one we want to spoof
    if (lpValueName)
    {
        for (int i = 0; g_hwidRegValues[i]; i++)
        {
            if (lstrcmpW(lpValueName, g_hwidRegValues[i]) == 0)
                return TRUE;
        }
    }
    return FALSE;
}

static LONG WINAPI HookedRegQueryValueExW(
    HKEY    hKey,
    LPCWSTR lpValueName,
    LPDWORD lpReserved,
    LPDWORD lpType,
    LPBYTE  lpData,
    LPDWORD lpcbData)
{
    LONG result = g_realRegQueryValueExW ?
        g_realRegQueryValueExW(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData) :
        RegQueryValueExW(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);

    if (!g_hwidCached || !lpValueName || !lpcbData)
        return result;

    // Check if this is an HWID value we want to spoof
    if (!IsHwidRegistryKey(hKey, lpValueName))
        return result;

    {
        const WCHAR* spoofValue = NULL;

        if (lstrcmpW(lpValueName, L"ProcessorNameString") == 0 ||
            lstrcmpW(lpValueName, L"Identifier") == 0)
            spoofValue = g_cachedHwid.CPU_Name;

        if (lstrcmpW(lpValueName, L"BIOSVendor") == 0)
            spoofValue = g_cachedHwid.BIOS_Vendor;

        if (lstrcmpW(lpValueName, L"BIOSVersion") == 0)
            spoofValue = g_cachedHwid.BIOS_Version;

        if (lstrcmpW(lpValueName, L"BaseBoardManufacturer") == 0)
            spoofValue = g_cachedHwid.Baseboard_Manufacturer;

        if (lstrcmpW(lpValueName, L"BaseBoardProduct") == 0)
            spoofValue = g_cachedHwid.Baseboard_Product;

        if (lstrcmpW(lpValueName, L"SystemManufacturer") == 0)
            spoofValue = g_cachedHwid.System_Manufacturer;

        if (lstrcmpW(lpValueName, L"SystemProductName") == 0)
            spoofValue = g_cachedHwid.System_Product;

        if (lstrcmpW(lpValueName, L"SystemSerialNumber") == 0)
            spoofValue = g_cachedHwid.System_Serial;

        if (spoofValue && spoofValue[0] != L'\0')
        {
            size_t valueBytes = lstrlenW(spoofValue) * sizeof(WCHAR);
            if (lpData && *lpcbData >= (DWORD)(valueBytes + sizeof(WCHAR)))
            {
                memcpy(lpData, spoofValue, valueBytes + sizeof(WCHAR));
                if (lpType) *lpType = REG_SZ;
                *lpcbData = (DWORD)valueBytes;
                return ERROR_SUCCESS;
            }
            else if (!lpData)
            {
                // Caller just querying size
                if (lpType) *lpType = REG_SZ;
                *lpcbData = (DWORD)(valueBytes + sizeof(WCHAR));
                return ERROR_SUCCESS;
            }
        }
    }

    return result;
}

static LONG WINAPI HookedRegQueryValueExA(
    HKEY    hKey,
    LPCSTR  lpValueName,
    LPDWORD lpReserved,
    LPDWORD lpType,
    LPBYTE  lpData,
    LPDWORD lpcbData)
{
    // Convert ANSI value name to wide for comparison, then delegate to W hook
    // for the actual spoofing logic
    LONG result = g_realRegQueryValueExA ?
        g_realRegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData) :
        RegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);

    if (!g_hwidCached || !lpValueName || !lpcbData)
        return result;

    // Check if this is an HWID value we want to spoof
    BOOL isHwid = FALSE;
    for (int i = 0; g_hwidRegValues[i]; i++)
    {
        int len = lstrlenA(lpValueName);
        int wlen = MultiByteToWideChar(CP_ACP, 0, lpValueName, len, NULL, 0);
        if (wlen > 0)
        {
            WCHAR* wbuf = (WCHAR*)_alloca((wlen + 1) * sizeof(WCHAR));
            MultiByteToWideChar(CP_ACP, 0, lpValueName, len, wbuf, wlen);
            wbuf[wlen] = L'\0';
            if (lstrcmpW(wbuf, g_hwidRegValues[i]) == 0)
            {
                isHwid = TRUE;
                break;
            }
        }
    }

    if (!isHwid)
        return result;

    // For simplicity, fall through to real result for ANSI variant.
    // A full implementation would convert cached WCHAR values to ANSI.
    return result;
}

// ============================================================
// HookedCoCreateInstance — intercept WMI/COM hardware enumeration
// ============================================================

// CLSID for WbemLocator: {DCB00001-EFE7-11CE-9881-00AA003891A7}
static const CLSID CLSID_WbemLocator =
    { 0xDCB00001, 0xEFE7, 0x11CE, { 0x98, 0x81, 0x00, 0xAA, 0x00, 0x38, 0x91, 0xA7 } };

static HRESULT WINAPI HookedCoCreateInstance(
    REFCLSID rclsid,
    LPUNKNOWN pUnkOuter,
    DWORD dwClsContext,
    REFIID riid,
    LPVOID* ppv)
{
    // Check if this is a WMI-related CLSID we might want to intercept
    if (IsEqualGUID(rclsid, CLSID_WbemLocator))
    {
        // We don't fully implement a fake WMI provider (too complex in user mode),
        // but we allow the real CoCreateInstance to proceed. In a more advanced
        // implementation, we could hook the returned IWbemServices vtable.
    }

    return g_realCoCreateInstance ?
        g_realCoCreateInstance(rclsid, pUnkOuter, dwClsContext, riid, ppv) :
        CoCreateInstance(rclsid, pUnkOuter, dwClsContext, riid, ppv);
}

// ============================================================
// Hook HWID APIs in the host process module, gated by group bitmask
// ============================================================

// Hook all enabled HWID APIs into one module's IAT.
static BOOL HookIATInSingleModule(HMODULE hModule, DWORD groups)
{
    BOOL ok = TRUE;

    if (groups & HOOK_VOLUME)
    {
        ok &= HookIATFunction(hModule, "kernel32.dll", "GetVolumeInformationW",
                              (PROC)HookedGetVolumeInformationW,
                              (PROC*)&g_realGetVolumeInformationW);
        ok &= HookIATFunction(hModule, "kernel32.dll", "GetVolumeInformationA",
                              (PROC)HookedGetVolumeInformationA,
                              (PROC*)&g_realGetVolumeInformationA);
    }

    if (groups & HOOK_HOSTNAME)
    {
        ok &= HookIATFunction(hModule, "kernel32.dll", "GetComputerNameExW",
                              (PROC)HookedGetComputerNameExW,
                              (PROC*)&g_realGetComputerNameExW);
        ok &= HookIATFunction(hModule, "kernel32.dll", "GetComputerNameExA",
                              (PROC)HookedGetComputerNameExA,
                              (PROC*)&g_realGetComputerNameExA);
    }

    if (groups & HOOK_MAC)
    {
        ok &= HookIATFunction(hModule, "iphlpapi.dll", "GetAdaptersAddresses",
                              (PROC)HookedGetAdaptersAddresses,
                              (PROC*)&g_realGetAdaptersAddresses);
        ok &= HookIATFunction(hModule, "iphlpapi.dll", "GetAdaptersInfo",
                              (PROC)HookedGetAdaptersInfo,
                              (PROC*)&g_realGetAdaptersInfo);
    }

    if (groups & HOOK_DISK)
    {
        ok &= HookIATFunction(hModule, "kernel32.dll", "DeviceIoControl",
                              (PROC)HookedDeviceIoControl,
                              (PROC*)&g_realDeviceIoControl);
    }

    if (groups & HOOK_FIRMWARE)
    {
        ok &= HookIATFunction(hModule, "kernel32.dll", "GetSystemFirmwareTable",
                              (PROC)HookedGetSystemFirmwareTable,
                              (PROC*)&g_realGetSystemFirmwareTable);
    }

    if (groups & HOOK_GETPROCADDRESS)
    {
        ok &= HookIATFunction(hModule, "kernel32.dll", "GetProcAddress",
                              (PROC)HookedGetProcAddress,
                              (PROC*)&g_realGetProcAddress);
    }

    if (groups & HOOK_REGISTRY)
    {
        ok &= HookIATFunction(hModule, "advapi32.dll", "RegQueryValueExW",
                              (PROC)HookedRegQueryValueExW,
                              (PROC*)&g_realRegQueryValueExW);
        ok &= HookIATFunction(hModule, "advapi32.dll", "RegQueryValueExA",
                              (PROC)HookedRegQueryValueExA,
                              (PROC*)&g_realRegQueryValueExA);
    }

    if (groups & HOOK_WMI)
    {
        ok &= HookIATFunction(hModule, "ole32.dll", "CoCreateInstance",
                              (PROC)HookedCoCreateInstance,
                              (PROC*)&g_realCoCreateInstance);
    }

    return TRUE; // return TRUE even if individual hooks fail — module may not import all
}

// Hook the HWID APIs into every loaded module's IAT (PEB loader walk).
// This guarantees the host EXE — and any already-loaded DLL — has its
// import thunks patched, which GetModuleHandleW(NULL) inside DllMain
// alone would not do (it returns the DLL itself, not the host EXE).
static BOOL HookIATInAllModules(DWORD groups)
{
    Ptxdhg_PEB peb = GET_PEB();
    if (!peb || !peb->Ldr)
        return FALSE;

    Ptxdhg_PEB_LDR_DATA ldr = peb->Ldr;
    PLIST_ENTRY head = &ldr->InLoadOrderModuleList;
    PLIST_ENTRY flink = head->Flink;

    while (flink && flink != head)
    {
        Ptxdhg_LDR_DATA_TABLE_ENTRY entry =
            (Ptxdhg_LDR_DATA_TABLE_ENTRY)flink;
        PLIST_ENTRY next = entry->InLoadOrderLinks.Flink;

        __try
        {
            HMODULE hMod = (HMODULE)entry->DllBase;
            if (hMod)
            {
                WCHAR modName[MAX_PATH] = { 0 };
                GetModuleFileNameW(hMod, modName, MAX_PATH);
                DebugLogStr(L"MODULE", modName);
                HookIATInSingleModule(hMod, groups);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            // One module's import table is unreadable — skip it, keep walking.
        }

        flink = next;
    }

    return TRUE;
}

static BOOL HookHostAPIsByGroups(HMODULE hHostModule, DWORD groups)
{
    BOOL ok = TRUE;

    if (hHostModule)
        ok &= HookIATInSingleModule(hHostModule, groups);

    // Patch every loaded module so the host EXE's IAT is covered.
    ok &= HookIATInAllModules(groups);

    return TRUE; // return TRUE even if individual hooks fail — host may not import all
}

// ============================================================
// Payload initialization
// ============================================================

static int __stdcall InitializePayload(HMODULE hInst, int a2, int a3)
{
    // NOTE: g_hookGroups, ReadHwidSharedMemory() and HookHostAPIsByGroups()
    // are already done synchronously in DllMain before this thread starts.
    // This worker thread handles the remaining init that doesn't affect
    // hook interception: CPUID trap, PEB walk, events, trampoline, VEH.

    // Link the HWID cache to the CPUID trapper and install the CPUID trap
    // (only if HOOK_CPUID is enabled — this is the highest-detection component)
    CpuidTrapSetCache(&g_cachedHwid, &g_hwidCached);
    if (g_hookGroups & HOOK_CPUID)
    {
        InstallCpuidTrap();
        InstallCpuidTrapOnAllThreads();
    }

    // Walk PEB for target matching (guarded by SEH)
    WalkPEBForTarget();

    // Get module file name
    wchar_t self_path[MAX_PATH];
    GetModuleFileNameW(hInst, self_path, MAX_PATH);

    // Shared memory / file mapping (open, map, unmap, close)
    HANDLE hFileMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, SHARED_MAP_NAME);
    if (hFileMap)
    {
        LPVOID pShared = MapViewOfFile(hFileMap, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        if (pShared)
            UnmapViewOfFile(pShared);
        CloseHandle(hFileMap);
    }

    // Install the IAT hook (replaces dangerous inline hook)
    InstallImportHook();

    // InstallTrampoline() disabled — it patches the DLL's own code (CopyRuntimeString),
    // which is crash-prone and unnecessary for HWID spoofing. IAT hooks handle all
    // API interception safely instead.
    // InstallTrampoline();

    // Register vectored exception handler (correct signature now)
    AddVectoredExceptionHandler(1, VectoredExceptionHandler);

    // VM / hardware-ID detection (thread-safe now)
    {
        DWORD dummy[4] = { 0 };
        void* simd_buf = VirtualAlloc(NULL, 256, MEM_COMMIT, PAGE_READWRITE);
        if (simd_buf)
        {
            DetectHardwareIdSpoof(simd_buf, 0, dummy, dummy, HWID_CHECK_VALUE, simd_buf, 0, 0, 0);
            VirtualFree(simd_buf, 0, MEM_RELEASE);
        }
    }

    return TRUE;
}

// ============================================================
// Import hook — now uses safe IAT hooking
// ============================================================

static BOOL __stdcall InstallImportHook(void)
{
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!hKernel32) return FALSE;

    // Hook LoadLibraryW in our own module's IAT
    // This is far safer than inline-patching kernel32.dll code
    BOOL ok = HookIATFunction(g_moduleHandle, "kernel32.dll", "LoadLibraryW",
                              (PROC)HookedLoadLibraryW, (PROC*)&g_realLoadLibraryW);

    return ok;
}

// ============================================================
// Trampoline installation — with tracked memory for cleanup
// ============================================================

static void __stdcall InstallTrampoline(void)
{
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!hKernel32) return;

    FARPROC pVirtualAlloc = GetProcAddress(hKernel32, "VirtualAlloc");
    FARPROC pFlushIC = GetProcAddress(hKernel32, "FlushInstructionCache");
    if (!pVirtualAlloc || !pFlushIC) return;

    // Example: hook a stub in our own module (self-trampoline for demonstration)
    BYTE* original = (BYTE*)CopyRuntimeString;
    if (!original) return;

    DWORD old_protect = 0;
    if (!VirtualProtect(original, 5, PAGE_EXECUTE_READWRITE, &old_protect))
        return;

    // Free previous trampoline if any
    if (g_trampolineMemory)
    {
        VirtualFree(g_trampolineMemory, 0, MEM_RELEASE);
        g_trampolineMemory = NULL;
    }

    BYTE* tramp = (BYTE*)VirtualAlloc(NULL, TRAMPOLINE_SIZE, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!tramp)
    {
        VirtualProtect(original, 5, old_protect, &old_protect);
        return;
    }

    // Copy original 5 bytes
    memcpy(tramp, original, 5);

    // Write jmp from tramp+5 back to original+5
    DWORD rel = (DWORD)(original + 5) - (DWORD)(tramp + 5) - 5;
    tramp[5] = 0xE9;
    *(DWORD*)(tramp + 6) = rel;

    // Write jmp at original site to trampoline
    DWORD rel2 = (DWORD)tramp - (DWORD)original - 5;
    original[0] = 0xE9;
    *(DWORD*)(original + 1) = rel2;

    // Flush instruction cache
    typedef BOOL (WINAPI *FlushIC_t)(HANDLE, LPCVOID, DWORD);
    FlushIC_t pFlushICFunc = (FlushIC_t)pFlushIC;
    pFlushICFunc(GetCurrentProcess(), original, 5);
    pFlushICFunc(GetCurrentProcess(), tramp, TRAMPOLINE_SIZE);

    // Track for cleanup
    g_trampolineMemory = tramp;
    g_hookedCodeAddress = original;
    g_hookedCodeSize = 5;

    // Restore protection
    VirtualProtect(original, 5, old_protect, &old_protect);
}

// ============================================================
// Hooked function — TLS guard with correct logic
// ============================================================

static int __stdcall HookedFunction(int a1, int a2, int a3, int a4, int a5, int a6,
                                    int a7, int a8, int** a9)
{
    if (g_tlsIndex == TLS_OUT_OF_INDEXES)
    {
        if (g_originalHookFunction)
            return g_originalHookFunction(a1, a2, a3, a4, a5, a6, a7, a8, a9);
        return -2147467259; // 0x80004005
    }

    // Re-entrancy guard via TLS
    if (TlsGetValue(g_tlsIndex) != NULL)
    {
        if (g_originalHookFunction)
            return g_originalHookFunction(a1, a2, a3, a4, a5, a6, a7, a8, a9);
        return -2147467259;
    }

    TlsSetValue(g_tlsIndex, (LPVOID)1);

    int result = -2147467259;
    if (g_originalHookFunction)
        result = g_originalHookFunction(a1, a2, a3, a4, a5, a6, a7, a8, a9);

    if (result >= 0 && a9 != NULL)
    {
        int* v13 = *a9;
        if (v13 != NULL)
        {
            int v14 = *v13;
            if (v14 != 0)
            {
                typedef int (__stdcall *FnPtr)(int, int, wchar_t*, int, int, int);
                FnPtr v15 = (FnPtr)(v14 + 80);

                if (v15 != ReplacementHook && v15 != NULL)
                {
                    DWORD flOldProtect = 0;
                    if (VirtualProtect((LPVOID)(v14 + 80), 4, PAGE_EXECUTE_READWRITE, &flOldProtect))
                    {
                        if (!g_hookBytesSaved)
                        {
                            g_savedOriginalHookBytes = *(DWORD*)(v14 + 80);
                            g_hookBytesSaved = TRUE;
                        }

                        DWORD oldp = flOldProtect;
                        *(DWORD*)(v14 + 80) = (DWORD)ReplacementHook;
                        VirtualProtect((LPVOID)(v14 + 80), 4, oldp, &oldp);
                    }
                }
            }
        }
    }

    TlsSetValue(g_tlsIndex, NULL);
    return result;
}

// ============================================================
// Replacement hook
// ============================================================

static int __stdcall ReplacementHook(int a1, int a2, wchar_t* a3, int a4, int a5, int a6)
{
    return 0;
}

// ============================================================
// Vectored exception handler — CORRECT SIGNATURE
// ============================================================

static LONG WINAPI VectoredExceptionHandler(PEXCEPTION_POINTERS ExceptionInfo)
{
    return EXCEPTION_CONTINUE_SEARCH;
}

// ============================================================
// Hardware ID spoof — thread-safe
// ============================================================

static char* DetectHardwareIdSpoof(void* context, int reserved, DWORD* input, DWORD* output,
                                   int a5, void* a6, int a7, int a8, int a9)
{
    EnterCriticalSection(&g_hwidCriticalSection);

    if (g_hardwareIdFallback != 0)
    {
        // Fallback handler placeholder
    }

    static char data_buf[256] = { 0 };
    const char* nvme_markers[] = { "NVMe", "nvme", NULL };

    for (int i = 0; nvme_markers[i]; i++)
    {
        if (txdhg_strstr(data_buf, nvme_markers[i]) != NULL)
        {
            // VM detected — set spoof flag
            break;
        }
    }

    if (a5 != HWID_CHECK_VALUE)
    {
        LeaveCriticalSection(&g_hwidCriticalSection);
        return (char*)context;
    }

    LeaveCriticalSection(&g_hwidCriticalSection);
    return (char*)context;
}

// ============================================================
// Copy runtime string — NULL-safe
// ============================================================

static int __stdcall CopyRuntimeString(int a1, void* a2, size_t* a3)
{
    if (!a3)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }

    if (*a3 == 0)
    {
        SetLastError(ERROR_MORE_DATA);
        return 0;
    }

    return 1;
}
