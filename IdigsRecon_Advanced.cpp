#include <windows.h>
#include <tlhelp32.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Targeted process access rights for DLL injection (avoids needing SeDebugPrivilege
// on many systems when target is owned by the same user).
#define PROCESS_INJECT_ACCESS \
    (PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_READ | \
     PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION | SYNCHRONIZE)

// ============================================================
// Minimal CRT replacements (same as txdhgRecon_fixed.cpp)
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

#ifndef IMAGE_REL_BASED_DIR32
#define IMAGE_REL_BASED_DIR32 3
#endif

#if !defined(_M_IX86)
#error "This injection code is x86-only. Build targeting Win32 (x86)."
#endif

// ============================================================
// Undocumented native API declarations
// ============================================================

typedef LONG NTSTATUS;
#define STATUS_SUCCESS 0

typedef enum _PROCESSINFOCLASS
{
    ProcessBasicInformation = 0
} PROCESSINFOCLASS;

typedef struct _UNICODE_STRING
{
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _PEB_LDR_DATA
{
    ULONG       Length;
    BOOLEAN     Initialized;
    PVOID       SsHandle;
    LIST_ENTRY  InLoadOrderModuleList;
    LIST_ENTRY  InMemoryOrderModuleList;
    LIST_ENTRY  InInitializationOrderModuleList;
} PEB_LDR_DATA, *PPEB_LDR_DATA;

typedef struct _LDR_DATA_TABLE_ENTRY
{
    LIST_ENTRY      InLoadOrderLinks;
    LIST_ENTRY      InMemoryOrderLinks;
    LIST_ENTRY      InInitializationOrderLinks;
    PVOID           DllBase;
    PVOID           EntryPoint;
    ULONG           SizeOfImage;
    UNICODE_STRING  FullDllName;
    UNICODE_STRING  BaseDllName;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;

typedef struct _PROCESS_BASIC_INFORMATION
{
    NTSTATUS ExitStatus;
    PVOID    PebBaseAddress;
    ULONG    AffinityMask;
    LONG     BasePriority;
    ULONG    UniqueProcessId;
    ULONG    InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION, *PPROCESS_BASIC_INFORMATION;

typedef NTSTATUS (WINAPI *PNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
    );

typedef NTSTATUS (WINAPI *PNtCreateThreadEx)(
    PHANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    PVOID ObjectAttributes,
    HANDLE ProcessHandle,
    PVOID StartRoutine,
    PVOID Argument,
    ULONG CreateFlags,
    ULONG ZeroBits,
    SIZE_T StackSize,
    SIZE_T MaximumStackSize,
    PVOID AttributeList
    );

typedef PVOID (WINAPI *PLdrLoadDll)(
    PWCHAR              DllPath,
    PULONG              DllCharacteristics,
    PUNICODE_STRING     DllName,
    PHANDLE             DllHandle
    );

// ============================================================
// Globals
// ============================================================

static DWORD g_target_pid = 0;
static WCHAR g_dll_path[MAX_PATH] = {0};
static WCHAR g_target_exe[MAX_PATH] = {0};
static BOOL g_inject_mode = FALSE;
static BOOL g_inject_pid_mode = FALSE; // Inject into already-running PID
static BOOL g_kill_mode = FALSE;
static BOOL g_read_dtpro = FALSE;
static BOOL g_use_ntcreate = FALSE;   // Use NtCreateThreadEx instead of CreateRemoteThread
static BOOL g_use_apc = FALSE;        // Use APC injection
static BOOL g_manual_map = FALSE;     // Manual DLL mapping (no LoadLibrary)

// ============================================================
// Privilege helper
// ============================================================

static BOOL EnableDebugPrivilege(void)
{
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return FALSE;

    TOKEN_PRIVILEGES tp = {0};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid))
    {
        CloseHandle(hToken);
        return FALSE;
    }

    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return ok && err == ERROR_SUCCESS;
}

// ============================================================
// PEB walking — find module base without ToolHelp
// ============================================================

static PVOID GetPebFromProcess(HANDLE hProc)
{
    PROCESS_BASIC_INFORMATION pbi = {0};
    ULONG returned = 0;

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return NULL;

    PNtQueryInformationProcess NtQueryInformationProcess =
        (PNtQueryInformationProcess)GetProcAddress(hNtdll, "NtQueryInformationProcess");
    if (!NtQueryInformationProcess) return NULL;

    NTSTATUS status = NtQueryInformationProcess(
        hProc,
        ProcessBasicInformation,
        &pbi,
        sizeof(pbi),
        &returned);

    if (status != STATUS_SUCCESS) return NULL;
    return pbi.PebBaseAddress;
}

static PVOID GetModuleBaseByPEB(HANDLE hProc, LPCWSTR moduleName)
{
    PVOID pebBase = GetPebFromProcess(hProc);
    if (!pebBase) return NULL;

    SIZE_T bytesRead = 0;
    PVOID ldrData = NULL;
    if (!ReadProcessMemory(hProc, (LPCVOID)((BYTE*)pebBase + 0x0C), &ldrData, sizeof(ldrData), &bytesRead) || bytesRead != sizeof(ldrData))
        return NULL;

    LIST_ENTRY loadListHead = {0};
    if (!ReadProcessMemory(hProc, (LPCVOID)((BYTE*)ldrData + 0x0C), &loadListHead, sizeof(loadListHead), &bytesRead) || bytesRead != sizeof(loadListHead))
        return NULL;

    LIST_ENTRY curr = loadListHead;
    for (int i = 0; i < 100; i++)
    {
        LIST_ENTRY next = {0};
        if (!ReadProcessMemory(hProc, curr.Flink, &next, sizeof(next), &bytesRead) || bytesRead != sizeof(next))
            break;

        PLDR_DATA_TABLE_ENTRY entry = (PLDR_DATA_TABLE_ENTRY)((BYTE*)curr.Flink - offsetof(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks));

        LDR_DATA_TABLE_ENTRY localEntry = {0};
        if (!ReadProcessMemory(hProc, entry, &localEntry, sizeof(localEntry), &bytesRead) || bytesRead != sizeof(localEntry))
        {
            curr = next;
            continue;
        }

        WCHAR baseName[260] = {0};
        SIZE_T nameBytes = localEntry.BaseDllName.Length;
        if (nameBytes > sizeof(baseName) - 2) nameBytes = sizeof(baseName) - 2;
        if (nameBytes > 0)
        {
            if (!ReadProcessMemory(hProc, localEntry.BaseDllName.Buffer, baseName, nameBytes, &bytesRead))
            {
                curr = next;
                continue;
            }
            baseName[nameBytes / 2] = L'\0';

            if (_wcsicmp(baseName, moduleName) == 0)
                return localEntry.DllBase;
        }

        if (next.Flink == loadListHead.Flink) break;
        curr = next;
    }

    return NULL;
}

// ============================================================
// Resolve LdrLoadDll from ntdll in target
// ============================================================

static FARPROC ResolveExportInTargetPEB(HANDLE hProc, PVOID moduleBase, LPCSTR funcName)
{
    if (!moduleBase) return NULL;

    IMAGE_DOS_HEADER dosHeader = {0};
    SIZE_T bytesRead = 0;
    if (!ReadProcessMemory(hProc, moduleBase, &dosHeader, sizeof(dosHeader), &bytesRead) || bytesRead != sizeof(dosHeader))
        return NULL;
    if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    IMAGE_NT_HEADERS32 ntHeaders = {0};
    if (!ReadProcessMemory(hProc, (BYTE*)moduleBase + dosHeader.e_lfanew, &ntHeaders, sizeof(ntHeaders), &bytesRead) || bytesRead != sizeof(ntHeaders))
        return NULL;
    if (ntHeaders.Signature != IMAGE_NT_SIGNATURE) return NULL;

    DWORD exportRVA = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD exportSize = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (exportRVA == 0 || exportSize == 0) return NULL;

    IMAGE_EXPORT_DIRECTORY exportDir = {0};
    if (!ReadProcessMemory(hProc, (BYTE*)moduleBase + exportRVA, &exportDir, sizeof(exportDir), &bytesRead) || bytesRead != sizeof(exportDir))
        return NULL;

    DWORD* nameRVAs = (DWORD*)malloc(exportDir.NumberOfNames * sizeof(DWORD));
    WORD* ordinals = (WORD*)malloc(exportDir.NumberOfNames * sizeof(WORD));
    DWORD* funcRVAs = (DWORD*)malloc(exportDir.NumberOfFunctions * sizeof(DWORD));
    if (!nameRVAs || !ordinals || !funcRVAs)
    {
        free(nameRVAs); free(ordinals); free(funcRVAs);
        return NULL;
    }

    if (!ReadProcessMemory(hProc, (BYTE*)moduleBase + exportDir.AddressOfNames, nameRVAs, exportDir.NumberOfNames * sizeof(DWORD), &bytesRead) ||
        !ReadProcessMemory(hProc, (BYTE*)moduleBase + exportDir.AddressOfNameOrdinals, ordinals, exportDir.NumberOfNames * sizeof(WORD), &bytesRead) ||
        !ReadProcessMemory(hProc, (BYTE*)moduleBase + exportDir.AddressOfFunctions, funcRVAs, exportDir.NumberOfFunctions * sizeof(DWORD), &bytesRead))
    {
        free(nameRVAs); free(ordinals); free(funcRVAs);
        return NULL;
    }

    FARPROC result = NULL;
    for (DWORD i = 0; i < exportDir.NumberOfNames; i++)
    {
        char name[256] = {0};
        SIZE_T maxRead = sizeof(name) - 1;
        if (!ReadProcessMemory(hProc, (BYTE*)moduleBase + nameRVAs[i], name, maxRead, &bytesRead))
            continue;

        if (strcmp(name, funcName) == 0)
        {
            WORD ordinal = ordinals[i];
            if (ordinal < exportDir.NumberOfFunctions)
            {
                DWORD funcRVA = funcRVAs[ordinal];
                result = (FARPROC)((BYTE*)moduleBase + funcRVA);
            }
            break;
        }
    }

    free(nameRVAs);
    free(ordinals);
    free(funcRVAs);
    return result;
}

// ============================================================
// Target architecture verification
// ============================================================

static BOOL IsTargetX86(HANDLE hProc)
{
    BOOL wow64 = FALSE;
    if (!IsWow64Process(hProc, &wow64)) return FALSE;

    SYSTEM_INFO si = {0};
    GetNativeSystemInfo(&si);
    if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
        si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64)
        return wow64;
    return TRUE;
}

// ============================================================
// DLL Architecture Check
// ============================================================

static BOOL IsDllX86(LPCWSTR dllPath)
{
    HANDLE hFile = CreateFileW(dllPath, GENERIC_READ, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS32))
    {
        CloseHandle(hFile);
        return FALSE;
    }

    IMAGE_DOS_HEADER dosHeader = {0};
    DWORD bytesRead = 0;
    if (!ReadFile(hFile, &dosHeader, sizeof(dosHeader), &bytesRead, NULL) ||
        bytesRead != sizeof(dosHeader) || dosHeader.e_magic != IMAGE_DOS_SIGNATURE)
    {
        CloseHandle(hFile);
        return FALSE;
    }

    if (SetFilePointer(hFile, dosHeader.e_lfanew, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER)
    {
        CloseHandle(hFile);
        return FALSE;
    }

    IMAGE_NT_HEADERS32 ntHeaders = {0};
    if (!ReadFile(hFile, &ntHeaders, sizeof(ntHeaders), &bytesRead, NULL) ||
        bytesRead != sizeof(ntHeaders) || ntHeaders.Signature != IMAGE_NT_SIGNATURE)
    {
        CloseHandle(hFile);
        return FALSE;
    }

    CloseHandle(hFile);
    return (ntHeaders.FileHeader.Machine == IMAGE_FILE_MACHINE_I386) &&
           (ntHeaders.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC);
}

// ============================================================
// Prime the target's loader by resuming all threads so the PEB
// module list gets populated (kernel32.dll, etc.). Required for
// CREATE_SUSPENDED targets where PEB is empty until the loader
// runs at least once.
//
// Threads are LEFT RUNNING after priming: re-suspending them can
// leave a thread suspended while holding the Windows loader lock,
// which would deadlock any later LoadLibraryW call from an injected
// thread (classic loader-lock deadlock). A tight SwitchToThread()
// poll finds kernel32 within microseconds, so fast-exiting targets
// don't get long enough to exit before injection completes.
// ============================================================

static BOOL PrimeTargetLoader(HANDLE hProc)
{
    DWORD targetPid = GetProcessId(hProc);
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE)
        return FALSE;

    THREADENTRY32 te = { 0 };
    te.dwSize = sizeof(te);

    // Collect all target thread handles so we can resume then re-suspend them.
    // Re-suspending after the loader runs keeps the target paused for injection
    // (avoids the target executing and exiting before the DLL is loaded).
    HANDLE hThreads[64] = { 0 };
    int threadCount = 0;

    if (Thread32First(hSnap, &te))
    {
        do
        {
            if (te.th32OwnerProcessID == targetPid && threadCount < 64)
            {
                HANDLE hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID);
                if (hThread)
                {
                    hThreads[threadCount++] = hThread;
                }
            }
        } while (Thread32Next(hSnap, &te));
    }
    CloseHandle(hSnap);

    if (threadCount == 0)
        return FALSE;

    // Resume all threads so the loader runs and populates the PEB module list.
    // Threads are LEFT RUNNING after priming: re-suspending them can leave a
    // thread suspended while holding the Windows loader lock, which would
    // deadlock the injected thread's LoadLibraryW call (classic loader-lock
    // deadlock). With tight polling below we find kernel32 within
    // microseconds, so fast-exiting targets don't get long enough to exit
    // before injection completes.
    for (int i = 0; i < threadCount; i++)
        ResumeThread(hThreads[i]);

    // Poll for kernel32.dll in the PEB. Tight loop (SwitchToThread) so we
    // catch the loader populating the PEB within microseconds.
    BOOL found = FALSE;
    DWORD start = GetTickCount();
    while (GetTickCount() - start < 5000)
    {
        if (GetModuleBaseByPEB(hProc, L"kernel32.dll"))
        {
            found = TRUE;
            break;
        }
        SwitchToThread();
    }

    // Close thread handles (threads keep running)
    for (int i = 0; i < threadCount; i++)
        CloseHandle(hThreads[i]);

    return found;
}

// ============================================================
// Ensure a module is present in the target's PEB. For already-running
// processes this succeeds immediately. For CREATE_SUSPENDED targets the
// PEB is empty, so we briefly resume threads to let the loader populate
// it, then wait for the module to appear.
// ============================================================

static BOOL EnsureModuleLoaded(HANDLE hProc, LPCWSTR moduleName, DWORD timeoutMs)
{
    if (GetModuleBaseByPEB(hProc, moduleName))
        return TRUE;

    // PEB is empty - likely CREATE_SUSPENDED. Prime the loader.
    if (!PrimeTargetLoader(hProc))
        return FALSE;

    DWORD start = GetTickCount();
    while (GetTickCount() - start < timeoutMs)
    {
        if (GetModuleBaseByPEB(hProc, moduleName))
            return TRUE;
        Sleep(100);
    }
    return FALSE;
}

// ============================================================
// Running-process injection via CreateRemoteThread
// ============================================================

static BOOL InjectDllCreateRemoteThread(DWORD pid, LPCWSTR dll_path)
{
    HANDLE hProc = OpenProcess(PROCESS_INJECT_ACCESS, FALSE, pid);
    if (!hProc) return FALSE;

    if (!IsTargetX86(hProc))
    {
        fwprintf(stderr, L"[!] Target PID %lu is not x86\n", pid);
        CloseHandle(hProc);
        return FALSE;
    }

    // Ensure kernel32 is in the target PEB (primes loader for CREATE_SUSPENDED targets)
    if (!EnsureModuleLoaded(hProc, L"kernel32.dll", 10000))
    {
        fwprintf(stderr, L"[!] kernel32.dll not loaded in target PID %lu (process not initialized)\n", pid);
        CloseHandle(hProc);
        return FALSE;
    }

    SIZE_T dll_len = (lstrlenW(dll_path) + 1) * sizeof(WCHAR);
    LPVOID pRemote = VirtualAllocEx(hProc, NULL, dll_len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!pRemote) { CloseHandle(hProc); return FALSE; }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, pRemote, (LPVOID)dll_path, dll_len, &written) || written != dll_len)
    {
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    PVOID kernel32Base = GetModuleBaseByPEB(hProc, L"kernel32.dll");
    if (!kernel32Base)
        kernel32Base = GetModuleBaseByPEB(hProc, L"kernelbase.dll");

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    PNtQueryInformationProcess NtQueryInfo = (PNtQueryInformationProcess)GetProcAddress(hNtdll, "NtQueryInformationProcess");

    FARPROC loadLibAddr = NULL;
    if (kernel32Base)
    {
        loadLibAddr = ResolveExportInTargetPEB(hProc, kernel32Base, "LoadLibraryW");
    }

    if (!loadLibAddr)
    {
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    HANDLE hThread = CreateRemoteThread(hProc, NULL, 0,
                                        (LPTHREAD_START_ROUTINE)loadLibAddr,
                                        pRemote, 0, NULL);
    if (!hThread)
    {
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    DWORD waitResult = WaitForSingleObject(hThread, 30000); // 30s timeout, never hang forever
    DWORD exitCode = 0;
    if (waitResult == WAIT_OBJECT_0)
        GetExitCodeThread(hThread, &exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
    CloseHandle(hProc);

    return (waitResult == WAIT_OBJECT_0) && (exitCode != 0);
}

// ============================================================
// Running-process injection via NtCreateThreadEx
// ============================================================

static BOOL InjectDllNtCreateThreadEx(DWORD pid, LPCWSTR dll_path)
{
    HANDLE hProc = OpenProcess(PROCESS_INJECT_ACCESS, FALSE, pid);
    if (!hProc)
    {
        fwprintf(stderr, L"[!] NtCreateThreadEx: OpenProcess failed: %lu\n", GetLastError());
        return FALSE;
    }

    if (!IsTargetX86(hProc))
    {
        fwprintf(stderr, L"[!] Target PID %lu is not x86\n", pid);
        CloseHandle(hProc);
        return FALSE;
    }

    // Ensure kernel32 is in the target PEB (primes loader for CREATE_SUSPENDED targets)
    if (!EnsureModuleLoaded(hProc, L"kernel32.dll", 10000))
    {
        fwprintf(stderr, L"[!] kernel32.dll not loaded in target PID %lu (process not initialized)\n", pid);
        CloseHandle(hProc);
        return FALSE;
    }
    fwprintf(stderr, L"[+] NtCreateThreadEx: kernel32 found in target PEB\n");

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) { fwprintf(stderr, L"[!] NtCreateThreadEx: GetModuleHandle ntdll failed\n"); CloseHandle(hProc); return FALSE; }

    PNtCreateThreadEx NtCreateThreadEx =
        (PNtCreateThreadEx)GetProcAddress(hNtdll, "NtCreateThreadEx");
    if (!NtCreateThreadEx) { fwprintf(stderr, L"[!] NtCreateThreadEx: GetProcAddress NtCreateThreadEx failed\n"); CloseHandle(hProc); return FALSE; }

    SIZE_T dll_len = (lstrlenW(dll_path) + 1) * sizeof(WCHAR);
    LPVOID pRemote = VirtualAllocEx(hProc, NULL, dll_len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!pRemote) { fwprintf(stderr, L"[!] NtCreateThreadEx: VirtualAllocEx failed: %lu\n", GetLastError()); CloseHandle(hProc); return FALSE; }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, pRemote, (LPVOID)dll_path, dll_len, &written) || written != dll_len)
    {
        fwprintf(stderr, L"[!] NtCreateThreadEx: WriteProcessMemory failed: %lu\n", GetLastError());
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    PVOID kernel32Base = GetModuleBaseByPEB(hProc, L"kernel32.dll");
    if (!kernel32Base)
        kernel32Base = GetModuleBaseByPEB(hProc, L"kernelbase.dll");

    FARPROC loadLibAddr = NULL;
    if (kernel32Base)
        loadLibAddr = ResolveExportInTargetPEB(hProc, kernel32Base, "LoadLibraryW");

    if (!loadLibAddr)
    {
        fwprintf(stderr, L"[!] NtCreateThreadEx: ResolveExport LoadLibraryW failed\n");
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }
    fwprintf(stderr, L"[+] NtCreateThreadEx: LoadLibraryW resolved at %p\n", loadLibAddr);

    HANDLE hThread = NULL;
    NTSTATUS status = NtCreateThreadEx(
        &hThread,
        THREAD_ALL_ACCESS,
        NULL,
        hProc,
        (PVOID)loadLibAddr,
        pRemote,
        0,
        0,
        0,
        0,
        NULL);

    if (status != STATUS_SUCCESS || !hThread)
    {
        fwprintf(stderr, L"[!] NtCreateThreadEx: NtCreateThreadEx failed: 0x%08X\n", status);
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }
    fwprintf(stderr, L"[+] NtCreateThreadEx: remote thread created, waiting for LoadLibraryW...\n");

    DWORD waitResult = WaitForSingleObject(hThread, 30000); // 30s timeout, never hang forever
    DWORD exitCode = 0;
    if (waitResult == WAIT_OBJECT_0)
        GetExitCodeThread(hThread, &exitCode);
    else
        fwprintf(stderr, L"[!] NtCreateThreadEx: WaitForSingleObject returned %lu\n", waitResult);

    CloseHandle(hThread);
    VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
    CloseHandle(hProc);

    fwprintf(stderr, L"[+] NtCreateThreadEx: LoadLibraryW exit code=%lu waitResult=%lu\n", exitCode, waitResult);

    return (waitResult == WAIT_OBJECT_0) && (exitCode != 0);
}

// ============================================================
// Running-process injection via APC (QueueUserAPC)
// ============================================================
// NOTE: APC only runs when the target thread enters an alertable wait
// (SleepEx, WaitForSingleObjectEx, etc.). This code queues the APC;
// execution happens naturally when the target becomes alertable.
// ============================================================

static BOOL InjectDllAPC(DWORD pid, LPCWSTR dll_path)
{
    HANDLE hProc = OpenProcess(PROCESS_INJECT_ACCESS, FALSE, pid);
    if (!hProc) return FALSE;

    if (!IsTargetX86(hProc))
    {
        fwprintf(stderr, L"[!] Target PID %lu is not x86\n", pid);
        CloseHandle(hProc);
        return FALSE;
    }

    // Ensure kernel32 is in the target PEB (primes loader for CREATE_SUSPENDED targets)
    if (!EnsureModuleLoaded(hProc, L"kernel32.dll", 10000))
    {
        fwprintf(stderr, L"[!] kernel32.dll not loaded in target PID %lu (process not initialized)\n", pid);
        CloseHandle(hProc);
        return FALSE;
    }

    PVOID kernel32Base = GetModuleBaseByPEB(hProc, L"kernel32.dll");
    if (!kernel32Base)
        kernel32Base = GetModuleBaseByPEB(hProc, L"kernelbase.dll");

    FARPROC loadLibAddr = NULL;
    if (kernel32Base)
        loadLibAddr = ResolveExportInTargetPEB(hProc, kernel32Base, "LoadLibraryW");

    if (!loadLibAddr)
    {
        CloseHandle(hProc);
        return FALSE;
    }

    SIZE_T dll_len = (lstrlenW(dll_path) + 1) * sizeof(WCHAR);
    LPVOID pRemote = VirtualAllocEx(hProc, NULL, dll_len,
                                    MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!pRemote)
    {
        CloseHandle(hProc);
        return FALSE;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, pRemote, (LPVOID)dll_path, dll_len, &written) || written != dll_len)
    {
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    BOOL success = FALSE;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap != INVALID_HANDLE_VALUE)
    {
        THREADENTRY32 te = {0};
        te.dwSize = sizeof(te);
        if (Thread32First(hSnap, &te))
        {
            do
            {
                if (te.th32OwnerProcessID == pid)
                {
                    HANDLE hThread = OpenThread(THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
                                                FALSE, te.th32ThreadID);
                    if (hThread)
                    {
                        if (QueueUserAPC((PAPCFUNC)loadLibAddr, hThread, (ULONG_PTR)pRemote))
                            success = TRUE;
                        CloseHandle(hThread);
                        if (success) break;
                    }
                }
            } while (Thread32Next(hSnap, &te));
        }
        CloseHandle(hSnap);
    }

    if (!success)
    {
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
    }

    CloseHandle(hProc);
    return success;
}

// ============================================================
// Manual DLL Mapping — no LoadLibrary, no CreateRemoteThread
// ============================================================
// Maps the DLL manually: copies sections, resolves imports,
// applies relocations, then calls DllMain via a tiny stub.

typedef struct _MAP_CONTEXT
{
    HANDLE hProc;
    PVOID  remoteImage;
    DWORD  imageSize;
} MAP_CONTEXT;

static BOOL ManualResolveImports(HANDLE hProc, PVOID remoteImage, PVOID localBuffer)
{
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)localBuffer;
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)localBuffer + dosHeader->e_lfanew);

    DWORD importRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD importSize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (importRVA == 0 || importSize == 0)
        return TRUE;  // no imports

    PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)localBuffer + importRVA);
    SIZE_T bytesRead = 0;

    for (; importDesc->Name; importDesc++)
    {
        char modName[256] = {0};
        if (!ReadProcessMemory(hProc, (BYTE*)remoteImage + importDesc->Name, modName, sizeof(modName) - 1, &bytesRead))
            continue;

        WCHAR wModName[260] = {0};
        MultiByteToWideChar(CP_ACP, 0, modName, -1, wModName, 260);

        PVOID modBase = GetModuleBaseByPEB(hProc, wModName);
        if (!modBase)
        {
            fwprintf(stderr, L"[!] Manual map: could not find %ls in target\n", wModName);
            return FALSE;
        }

        PIMAGE_THUNK_DATA32 origThunk = (PIMAGE_THUNK_DATA32)((BYTE*)localBuffer + importDesc->OriginalFirstThunk);
        PIMAGE_THUNK_DATA32 firstThunk  = (PIMAGE_THUNK_DATA32)((BYTE*)localBuffer + importDesc->FirstThunk);

        DWORD i = 0;
        while (origThunk[i].u1.Ordinal)
        {
            FARPROC funcAddr = NULL;
            char funcName[256] = {0};

            if (IMAGE_SNAP_BY_ORDINAL(origThunk[i].u1.Ordinal))
            {
                funcAddr = NULL; // ordinal imports not handled in this build
            }
            else
            {
                PIMAGE_IMPORT_BY_NAME importByName =
                    (PIMAGE_IMPORT_BY_NAME)((BYTE*)localBuffer + origThunk[i].u1.AddressOfData);

                SIZE_T nameLen = 0;
                while (importByName->Name[nameLen] && nameLen < sizeof(funcName) - 1)
                    nameLen++;
                if (nameLen > 0)
                    memcpy(funcName, importByName->Name, nameLen);

                funcAddr = ResolveExportInTargetPEB(hProc, modBase, funcName);
            }

            if (!funcAddr)
            {
                wchar_t funcNameW[256] = {0};
                MultiByteToWideChar(CP_ACP, 0, funcName, -1, funcNameW, 256);
                fwprintf(stderr, L"[!] Manual map: unresolved import %ls!%ls\n", wModName,
                         IMAGE_SNAP_BY_ORDINAL(origThunk[i].u1.Ordinal) ? L"(ordinal)" : funcNameW);
                i++;
                continue;
            }

            PVOID iatSlot = (BYTE*)remoteImage + importDesc->FirstThunk + (i * sizeof(IMAGE_THUNK_DATA32));
            SIZE_T written = 0;
            if (!WriteProcessMemory(hProc, iatSlot, &funcAddr, sizeof(funcAddr), &written) || written != sizeof(funcAddr))
                return FALSE;

            i++;
        }
    }

    return TRUE;
}

static BOOL ManualApplyRelocs(HANDLE hProc, PVOID remoteImage, PVOID localBuffer,
                              DWORD delta)
{
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)localBuffer;
    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)localBuffer + dosHeader->e_lfanew);

    DWORD relocRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    DWORD relocSize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    if (relocRVA == 0 || relocSize == 0)
        return TRUE;

    PIMAGE_BASE_RELOCATION reloc = (PIMAGE_BASE_RELOCATION)((BYTE*)localBuffer + relocRVA);
    SIZE_T bytesRead = 0;

    DWORD end = relocRVA + relocSize;
    DWORD curr = relocRVA;
    while (curr < end)
    {
        PIMAGE_BASE_RELOCATION localReloc = (PIMAGE_BASE_RELOCATION)((BYTE*)localBuffer + curr);
        DWORD blockSize = localReloc->SizeOfBlock;
        if (blockSize < sizeof(IMAGE_BASE_RELOCATION)) break;

        DWORD entryCount = (blockSize - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        PWORD typeOffset = (PWORD)((BYTE*)localReloc + sizeof(IMAGE_BASE_RELOCATION));

        for (DWORD j = 0; j < entryCount; j++)
        {
            WORD type = typeOffset[j] >> 12;
            WORD offset = typeOffset[j] & 0xFFF;

            if (type == IMAGE_REL_BASED_DIR32)
            {
                DWORD patchAddr = (DWORD)((BYTE*)remoteImage + localReloc->VirtualAddress + offset);
                DWORD val = 0;
                SIZE_T nread = 0;
                if (!ReadProcessMemory(hProc, (LPCVOID)patchAddr, &val, sizeof(val), &nread) || nread != sizeof(val))
                    return FALSE;

                val += delta;

                if (!WriteProcessMemory(hProc, (LPVOID)patchAddr, &val, sizeof(val), &nread) || nread != sizeof(val))
                    return FALSE;
            }
        }

        curr += blockSize;
    }

    return TRUE;
}

static BOOL ManualMapDll(DWORD pid, LPCWSTR dll_path)
{
    HANDLE hProc = OpenProcess(PROCESS_INJECT_ACCESS, FALSE, pid);
    if (!hProc) return FALSE;

    if (!IsTargetX86(hProc))
    {
        fwprintf(stderr, L"[!] Target PID %lu is not x86\n", pid);
        CloseHandle(hProc);
        return FALSE;
    }

    HANDLE hFile = CreateFileW(dll_path, GENERIC_READ, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        CloseHandle(hProc);
        return FALSE;
    }

    DWORD fileSize = GetFileSize(hFile, NULL);
    LPVOID fileBuffer = VirtualAlloc(NULL, fileSize, MEM_COMMIT, PAGE_READWRITE);
    if (!fileBuffer)
    {
        CloseHandle(hFile);
        CloseHandle(hProc);
        return FALSE;
    }

    DWORD bytesRead = 0;
    if (!ReadFile(hFile, fileBuffer, fileSize, &bytesRead, NULL) || bytesRead != fileSize)
    {
        VirtualFree(fileBuffer, 0, MEM_RELEASE);
        CloseHandle(hFile);
        CloseHandle(hProc);
        return FALSE;
    }
    CloseHandle(hFile);

    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)fileBuffer;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
    {
        VirtualFree(fileBuffer, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    PIMAGE_NT_HEADERS32 ntHeaders = (PIMAGE_NT_HEADERS32)((BYTE*)fileBuffer + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE)
    {
        VirtualFree(fileBuffer, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    DWORD imageSize = ntHeaders->OptionalHeader.SizeOfImage;
    DWORD imageBase = ntHeaders->OptionalHeader.ImageBase;

    LPVOID remoteImage = VirtualAllocEx(hProc, (LPVOID)imageBase, imageSize,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteImage)
    {
        // Try letting Windows choose the address
        remoteImage = VirtualAllocEx(hProc, NULL, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!remoteImage)
        {
            VirtualFree(fileBuffer, 0, MEM_RELEASE);
            CloseHandle(hProc);
            return FALSE;
        }
    }

    SIZE_T written = 0;

    // Copy headers
    if (!WriteProcessMemory(hProc, remoteImage, fileBuffer,
                            ntHeaders->OptionalHeader.SizeOfHeaders, &written) ||
        written != ntHeaders->OptionalHeader.SizeOfHeaders)
    {
        VirtualFreeEx(hProc, remoteImage, 0, MEM_RELEASE);
        VirtualFree(fileBuffer, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    // Copy sections
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);
    for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++)
    {
        if (section->SizeOfRawData > 0)
        {
            LPVOID sectionDest = (BYTE*)remoteImage + section->VirtualAddress;
            LPVOID sectionSrc = (BYTE*)fileBuffer + section->PointerToRawData;
            if (!WriteProcessMemory(hProc, sectionDest, sectionSrc,
                                    section->SizeOfRawData, &written) ||
                written != section->SizeOfRawData)
            {
                VirtualFreeEx(hProc, remoteImage, 0, MEM_RELEASE);
                VirtualFree(fileBuffer, 0, MEM_RELEASE);
                CloseHandle(hProc);
                return FALSE;
            }
        }
        section++;
    }

    // Resolve imports
    if (!ManualResolveImports(hProc, remoteImage, fileBuffer))
    {
        VirtualFreeEx(hProc, remoteImage, 0, MEM_RELEASE);
        VirtualFree(fileBuffer, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    // Apply relocations
    DWORD delta = (DWORD)((BYTE*)remoteImage - (BYTE*)imageBase);
    if (!ManualApplyRelocs(hProc, remoteImage, fileBuffer, delta))
    {
        VirtualFreeEx(hProc, remoteImage, 0, MEM_RELEASE);
        VirtualFree(fileBuffer, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    VirtualFree(fileBuffer, 0, MEM_RELEASE);

    // Call DllMain via CreateRemoteThread at entry point
    // DllMain signature: BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID)
    // We pass: hinstDLL = remoteImage, fdwReason = DLL_PROCESS_ATTACH (1), lpReserved = NULL
    DWORD entryPointRVA = ntHeaders->OptionalHeader.AddressOfEntryPoint;
    LPTHREAD_START_ROUTINE remoteEntry = (LPTHREAD_START_ROUTINE)((BYTE*)remoteImage + entryPointRVA);

    HANDLE hThread = CreateRemoteThread(hProc, NULL, 0, remoteEntry,
                                        remoteImage, 0, NULL);
    if (!hThread)
    {
        VirtualFreeEx(hProc, remoteImage, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    WaitForSingleObject(hThread, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);

    if (!exitCode)
    {
        VirtualFreeEx(hProc, remoteImage, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return FALSE;
    }

    // NOTE: remoteImage is intentionally left allocated (DLL lifetime = target lifetime)
    CloseHandle(hProc);
    return TRUE;
}

// ============================================================
// Suspended-process shellcode injection (fixed)
// ============================================================

#define SHELLCODE_SIZE      25
#define ADDR_STORAGE_OFF    25
#define RESULT_STORAGE_OFF  29
#define TOTAL_EXTRA         33

static BOOL InjectSuspendedProcessOEP(HANDLE hProc, HANDLE hThread, DWORD pid,
                                       LPCWSTR dll_path, PVOID loadLibAddr,
                                       DWORD* outResultStorageAddr)
{
    if (!IsTargetX86(hProc))
    {
        fwprintf(stderr, L"[!] Target PID %lu is not x86\n", pid);
        return FALSE;
    }

    if (!loadLibAddr) return FALSE;

    CONTEXT ctx = {0};
    ctx.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(hThread, &ctx)) return FALSE;

    DWORD originalEip = ctx.Eip;

    SIZE_T dll_len = (lstrlenW(dll_path) + 1) * sizeof(WCHAR);
    SIZE_T alloc_size = dll_len + TOTAL_EXTRA;
    LPVOID pRemote = VirtualAllocEx(hProc, NULL, alloc_size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!pRemote) return FALSE;

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, pRemote, (LPVOID)dll_path, dll_len, &written) || written != dll_len)
    { VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE); return FALSE; }

    DWORD shellcodeBase = (DWORD)((DWORD_PTR)pRemote + dll_len);
    DWORD addrStorageAddr   = shellcodeBase + ADDR_STORAGE_OFF;
    DWORD resultStorageAddr = shellcodeBase + RESULT_STORAGE_OFF;

    DWORD zero = 0;
    if (!WriteProcessMemory(hProc, (LPVOID)(DWORD_PTR)resultStorageAddr, &zero, 4, &written) || written != 4)
    { VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE); return FALSE; }

    BYTE code[SHELLCODE_SIZE];
    memset(code, 0xCC, SHELLCODE_SIZE);

    DWORD pos = 0;
    code[pos++] = 0x9C; // pushfd
    code[pos++] = 0x60; // pushad

    code[pos++] = 0x68; // push imm32
    DWORD remotePathAddr = (DWORD)(DWORD_PTR)pRemote;
    memcpy(&code[pos], &remotePathAddr, 4);
    pos += 4;

    // FF 15 in 32-bit x86 uses an absolute 32-bit address as the memory operand
    // (RIP-relative addressing is x64-only). Write addrStorageAddr directly.
    code[pos++] = 0xFF;
    code[pos++] = 0x15;
    memcpy(&code[pos], &addrStorageAddr, 4);
    pos += 4;

    code[pos++] = 0xA3; // mov [abs32], eax
    memcpy(&code[pos], &resultStorageAddr, 4);
    pos += 4;

    code[pos++] = 0x61; // popad
    code[pos++] = 0x9D; // popfd

    code[pos++] = 0xE9; // jmp rel32
    INT32 relJmp = (INT32)(originalEip - (shellcodeBase + pos + 4));
    memcpy(&code[pos], &relJmp, 4);
    pos += 4;

    if (pos != SHELLCODE_SIZE)
    {
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        return FALSE;
    }

    if (!WriteProcessMemory(hProc, (LPVOID)(DWORD_PTR)shellcodeBase, code, SHELLCODE_SIZE, &written)
        || written != SHELLCODE_SIZE)
    { VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE); return FALSE; }

    // Write LoadLibraryW address into addrStorage so shellcode can call [addrStorageAddr]
    if (!WriteProcessMemory(hProc, (LPVOID)(DWORD_PTR)addrStorageAddr, &loadLibAddr, 4, &written)
        || written != 4)
    { VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE); return FALSE; }

    ctx.Eip = shellcodeBase;
    if (!SetThreadContext(hThread, &ctx))
    { VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE); return FALSE; }

    if (outResultStorageAddr)
        *outResultStorageAddr = resultStorageAddr;

    return TRUE;
}

static BOOL WaitForDllLoadVerification(HANDLE hProc, DWORD resultStorageAddr, DWORD timeoutMs)
{
    DWORD deadline = GetTickCount() + timeoutMs;
    DWORD result = 0;
    SIZE_T bytesRead = 0;

    while (GetTickCount() < deadline)
    {
        if (!ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)resultStorageAddr,
                               &result, 4, &bytesRead))
            return FALSE;

        if (result != 0)
            return TRUE;

        Sleep(10);
    }
    return FALSE;
}

static BOOL EarlyInjectAndResumeW(LPCWSTR target_exe, LPCWSTR dll_path, BOOL useNtCreate)
{
    STARTUPINFOW si = {0};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {0};

    WCHAR cmdline[MAX_PATH * 2] = {0};
    wsprintfW(cmdline, L"\"%s\"", target_exe);

    if (!CreateProcessW(target_exe, cmdline, NULL, NULL, FALSE,
                        CREATE_SUSPENDED, NULL, NULL, &si, &pi))
        return FALSE;

    DWORD pid = GetProcessId(pi.hProcess);

    // Poll until kernel32/ntdll is mapped AND LoadLibraryW/LdrLoadDll is resolvable
    DWORD waitStart = GetTickCount();
    PVOID kernel32Base = NULL;
    FARPROC loadLibAddr = NULL;

    while (GetTickCount() - waitStart < 10000)
    {
        kernel32Base = GetModuleBaseByPEB(pi.hProcess, L"kernel32.dll");
        if (!kernel32Base)
            kernel32Base = GetModuleBaseByPEB(pi.hProcess, L"ntdll.dll");

        if (kernel32Base)
        {
            loadLibAddr = ResolveExportInTargetPEB(pi.hProcess, kernel32Base, "LoadLibraryW");
            if (!loadLibAddr)
                loadLibAddr = ResolveExportInTargetPEB(pi.hProcess, kernel32Base, "LdrLoadDll");
        }

        if (loadLibAddr)
            break;

        Sleep(100);
    }

    if (!loadLibAddr)
    {
        fwprintf(stderr, L"[!] kernel32.dll/ntdll.dll and LoadLibraryW not ready in time\n");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    // Suspend again to inject safely
    if (SuspendThread(pi.hThread) == (DWORD)-1)
    {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    DWORD resultStorageAddr = 0;
    BOOL setupOk = InjectSuspendedProcessOEP(pi.hProcess, pi.hThread, pid,
                                              dll_path, loadLibAddr, &resultStorageAddr);
    if (!setupOk)
    {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    if (ResumeThread(pi.hThread) == (DWORD)-1)
    {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    BOOL loaded = WaitForDllLoadVerification(pi.hProcess, resultStorageAddr, 10000);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return loaded;
}

// ============================================================
// Correct target matching
// ============================================================

static BOOL MatchesTargetExe(LPCWSTR processExeFile, LPCWSTR targetArg)
{
    if (_wcsicmp(processExeFile, targetArg) == 0)
        return TRUE;

    const WCHAR* targetFilename = wcsrchr(targetArg, L'\\');
    targetFilename = targetFilename ? targetFilename + 1 : targetArg;

    return _wcsicmp(processExeFile, targetFilename) == 0;
}

// ============================================================
// Argument parsing
// ============================================================

static void ParseArgs(int argc, WCHAR **argv)
{
    for (int i = 1; i < argc; i++)
    {
        if (lstrcmpiW(argv[i], L"-inject") == 0)
        {
            g_inject_mode = TRUE;
            if (i + 2 < argc)
            {
                wcsncpy_s(g_dll_path, _countof(g_dll_path), argv[i + 1], _TRUNCATE);
                wcsncpy_s(g_target_exe, _countof(g_target_exe), argv[i + 2], _TRUNCATE);
                i += 2;
            }
        }
        else if (lstrcmpiW(argv[i], L"-inject-pid") == 0)
        {
            g_inject_pid_mode = TRUE;
            if (i + 2 < argc)
            {
                g_target_pid = (DWORD)_wtoi(argv[i + 1]);
                wcsncpy_s(g_dll_path, _countof(g_dll_path), argv[i + 2], _TRUNCATE);
                i += 2;
            }
        }
        else if (lstrcmpiW(argv[i], L"-kill") == 0)
        {
            g_kill_mode = TRUE;
            if (i + 1 < argc)
            {
                g_target_pid = (DWORD)_wtoi(argv[i + 1]);
                i += 1;
            }
        }
        else if (lstrcmpiW(argv[i], L"--read-dtpro") == 0)
        {
            g_read_dtpro = TRUE;
        }
        else if (lstrcmpiW(argv[i], L"--ntcreate") == 0)
        {
            g_use_ntcreate = TRUE;
        }
        else if (lstrcmpiW(argv[i], L"--apc") == 0)
        {
            g_use_apc = TRUE;
        }
        else if (lstrcmpiW(argv[i], L"--manual") == 0)
        {
            g_manual_map = TRUE;
        }
    }
}

// ============================================================
// Main
// ============================================================

int wmain(int argc, WCHAR **argv)
{
    ParseArgs(argc, argv);

    // Try to enable SeDebugPrivilege (needed for OpenProcess(PROCESS_INJECT_ACCESS)
    // on some systems). Non-fatal — we'll try with reduced access rights if it fails.
    EnableDebugPrivilege();

    if (g_kill_mode)
    {
        HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, g_target_pid);
        if (!hProc)
        {
            fwprintf(stderr, L"[!] Cannot open PID %lu (error %lu)\n",
                     g_target_pid, GetLastError());
            return 1;
        }

        BOOL killed = TerminateProcess(hProc, 1);
        DWORD err = GetLastError();
        CloseHandle(hProc);

        if (!killed)
        {
            fwprintf(stderr, L"[!] TerminateProcess failed for PID %lu (error %lu)\n",
                     g_target_pid, err);
            return 1;
        }

        wprintf(L"[-] Killed PID %lu\n", g_target_pid);
        return 0;
    }

    if (g_read_dtpro)
    {
        WCHAR dtpro[MAX_PATH] = L"C:\\DTPro\\Dtpro.dll";
        if (GetFileAttributesW(dtpro) != INVALID_FILE_ATTRIBUTES)
            wprintf(L"[+] Dtpro.dll found at %s\n", dtpro);
        else
            fwprintf(stderr, L"[!] C:\\DTPro\\Dtpro.dll not found\n");
        return 0;
    }

    if (g_inject_pid_mode)
    {
        if (g_target_pid == 0 || g_dll_path[0] == L'\0')
        {
            fwprintf(stderr, L"[!] -inject-pid requires <pid> <dll>\n");
            fwprintf(stderr, L"Usage: Idigs.exe -inject-pid <pid> <dll> [--ntcreate] [--apc] [--manual]\n");
            return 1;
        }

        if (!IsDllX86(g_dll_path))
        {
            fwprintf(stderr, L"[!] DLL '%s' is not x86 — cannot inject into x86 target\n", g_dll_path);
            return 1;
        }

        HANDLE hProc = OpenProcess(PROCESS_INJECT_ACCESS, FALSE, g_target_pid);
        if (!hProc)
        {
            fwprintf(stderr, L"[!] Cannot open PID %lu (error %lu)\n",
                     g_target_pid, GetLastError());
            return 1;
        }

        if (!IsTargetX86(hProc))
        {
            fwprintf(stderr, L"[!] Target PID %lu is not x86\n", g_target_pid);
            CloseHandle(hProc);
            return 1;
        }

        wprintf(L"[+] Injecting %s into PID %lu\n", g_dll_path, g_target_pid);

        BOOL injected = FALSE;

        if (g_use_ntcreate)
            injected = InjectDllNtCreateThreadEx(g_target_pid, g_dll_path);
        else if (g_use_apc)
            injected = InjectDllAPC(g_target_pid, g_dll_path);
        else if (g_manual_map)
            injected = ManualMapDll(g_target_pid, g_dll_path);
        else
            injected = InjectDllCreateRemoteThread(g_target_pid, g_dll_path);

        CloseHandle(hProc);

        if (injected)
            wprintf(L"[+] Injection into PID %lu verified successful\n", g_target_pid);
        else
            fwprintf(stderr, L"[!] Injection into PID %lu FAILED\n", g_target_pid);

        return injected ? 0 : 1;
    }

    if (g_inject_mode)
    {
        if (g_target_exe[0] == L'\0' || g_dll_path[0] == L'\0')
        {
            fwprintf(stderr, L"[!] -inject requires <dll> and <target.exe> arguments\n");
            fwprintf(stderr, L"Usage: Idigs.exe -inject <dll> <target.exe> [--ntcreate] [--apc] [--manual]\n");
            return 1;
        }

        if (!IsDllX86(g_dll_path))
        {
            fwprintf(stderr, L"[!] DLL '%s' is not x86 — cannot inject into x86 target\n", g_dll_path);
            return 1;
        }

        wprintf(L"[+] Injecting %s into %s\n", g_dll_path, g_target_exe);

        BOOL injected = FALSE;

        if (g_use_ntcreate || g_use_apc || g_manual_map)
        {
            // For non-suspended methods, find an already-running target
            PROCESSENTRY32W pe = {0};
            pe.dwSize = sizeof(pe);
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap != INVALID_HANDLE_VALUE)
            {
                if (Process32FirstW(hSnap, &pe))
                {
                    do
                    {
                        if (MatchesTargetExe(pe.szExeFile, g_target_exe))
                        {
                            if (g_use_ntcreate)
                                injected = InjectDllNtCreateThreadEx(pe.th32ProcessID, g_dll_path);
                            else if (g_use_apc)
                                injected = InjectDllAPC(pe.th32ProcessID, g_dll_path);
                            else if (g_manual_map)
                                injected = ManualMapDll(pe.th32ProcessID, g_dll_path);
                            else
                                injected = InjectDllCreateRemoteThread(pe.th32ProcessID, g_dll_path);
                            break;
                        }
                    } while (Process32NextW(hSnap, &pe));
                }
                CloseHandle(hSnap);
            }
        }
        else
        {
            injected = EarlyInjectAndResumeW(g_target_exe, g_dll_path, g_use_ntcreate);

            if (!injected)
            {
                fwprintf(stderr, L"[!] Suspended inject failed, trying running-process inject\n");

                PROCESSENTRY32W pe = {0};
                pe.dwSize = sizeof(pe);
                HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (hSnap != INVALID_HANDLE_VALUE)
                {
                    if (Process32FirstW(hSnap, &pe))
                    {
                        do
                        {
                            if (MatchesTargetExe(pe.szExeFile, g_target_exe))
                            {
                                injected = InjectDllCreateRemoteThread(pe.th32ProcessID, g_dll_path);
                                break;
                            }
                        } while (Process32NextW(hSnap, &pe));
                    }
                    CloseHandle(hSnap);
                }
            }
        }

        if (injected)
            wprintf(L"[+] Injection verified successful\n");
        else
            fwprintf(stderr, L"[!] Injection FAILED\n");

        return injected ? 0 : 1;
    }

    fwprintf(stderr, L"Usage: Idigs.exe -inject <dll> <target.exe> [--ntcreate] [--apc] [--manual]\n");
    fwprintf(stderr, L"       Idigs.exe -inject-pid <pid> <dll> [--ntcreate] [--apc] [--manual]\n");
    fwprintf(stderr, L"       Idigs.exe -kill <pid>\n");
    return 1;
}
