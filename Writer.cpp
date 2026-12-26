// Writer.cpp — Launches target suspended, creates all shared-memory blocks,
// calls injector with PID automatically, resumes target on success,
// and stays alive while target runs so shared memory persists.
// Build: cl Writer.cpp /link /OUT:Writer.exe

#include <windows.h>
#include <stdio.h>

#define SHARED_MAP_NAME L"Local\\MS_RPC_SSP_SHARED"

#define HWID_SHARED_NAMES_COUNT 4
static const WCHAR* g_hwidSharedNames[] =
{
    L"Local\\uDigi_HWID",
    L"Local\\IRFAN_HWID",
    L"Local\\UFXR_HWID",
    L"Local\\uDigi_HWIDFXR_HWID"
};

#define HOOK_NONE               0x00000000
#define HOOK_VOLUME             0x00000001   // GetVolumeInformationW/A
#define HOOK_HOSTNAME           0x00000002   // GetComputerNameExW/A
#define HOOK_MAC                0x00000004   // GetAdaptersAddresses/Info
#define HOOK_DISK               0x00000008   // DeviceIoControl
#define HOOK_FIRMWARE           0x00000010   // GetSystemFirmwareTable
#define HOOK_GETPROCADDRESS     0x00000020   // GetProcAddress interception
#define HOOK_REGISTRY           0x00000040   // RegQueryValueExW/A
#define HOOK_WMI                0x00000080   // CoCreateInstance (WMI COM)
#define HOOK_CPUID              0x00000100   // CPUID VEH trap (highest detection)
#define HOOK_ALL                0xFFFFFFFF

#define XOR_KEY                 0xA5A5A5A5

// Common combinations
#define HOOK_LOW_DETECTION      (HOOK_VOLUME | HOOK_HOSTNAME | HOOK_MAC)   // 0x07
#define HOOK_ALL_EXCEPT_CPUID   (HOOK_ALL & ~HOOK_CPUID)                   // all except bit 0x100

// Simple hex string -> DWORD parser (replaces wcstoul to avoid CRT dependency).
// Accepts optional leading "0x" / "0X" prefix.
static DWORD ParseHexDwordW(const wchar_t* s)
{
    if (s[0] == L'0' && (s[1] == L'x' || s[1] == L'X'))
        s += 2;
    DWORD val = 0;
    for (; *s; s++)
    {
        WCHAR c = *s;
        if (c >= L'0' && c <= L'9') val = (val << 4) | (DWORD)(c - L'0');
        else if (c >= L'A' && c <= L'F') val = (val << 4) | (DWORD)(c - L'A' + 10);
        else if (c >= L'a' && c <= L'f') val = (val << 4) | (DWORD)(c - L'a' + 10);
        else break;
    }
    return val;
}

// Compare inject-method flag, accepting both "ntcreate" and "--ntcreate"
static BOOL IsInjectMethodFlag(const wchar_t* arg, const wchar_t* method)
{
    const wchar_t* p = arg;
    if (p[0] == L'-' && p[1] == L'-') p += 2;   // --ntcreate
    else if (p[0] == L'-') p += 1;              // -ntcreate
    return lstrcmpiW(p, method) == 0;
}

// Track all shared-memory handles/views for cleanup
static HANDLE g_maps[HWID_SHARED_NAMES_COUNT + 1]; // 4 HWID + 1 config
static LPVOID g_views[HWID_SHARED_NAMES_COUNT + 1];
static int g_mapCount = 0;

// Job object handle — ties target lifetime to Writer.
// When Writer exits (normally or force-killed), all processes in the job
// are killed automatically via JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
static HANDLE g_job = NULL;

static BOOL CreateSharedBlock(LPCWSTR name, LPCVOID data, DWORD dataSize, DWORD mapSize)
{
    HANDLE hMap = CreateFileMappingW(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, mapSize, name);
    if (!hMap)
    {
        wprintf(L"[!] CreateFileMappingW(%ls) failed: %lu\n", name, GetLastError());
        return FALSE;
    }

    LPVOID pView = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, mapSize);
    if (!pView)
    {
        wprintf(L"[!] MapViewOfFile(%ls) failed: %lu\n", name, GetLastError());
        CloseHandle(hMap);
        return FALSE;
    }

    if (data)
        CopyMemory(pView, data, dataSize);

    g_maps[g_mapCount] = hMap;
    g_views[g_mapCount] = pView;
    g_mapCount++;

    wprintf(L"[+] Shared memory created: %ls (%lu bytes)\n", name, mapSize);
    return TRUE;
}

static void CleanupAll(void)
{
    for (int i = 0; i < g_mapCount; i++)
    {
        if (g_views[i])
            UnmapViewOfFile(g_views[i]);
        if (g_maps[i])
            CloseHandle(g_maps[i]);
    }
    g_mapCount = 0;
}

int wmain(int argc, wchar_t* argv[])
{
    if (argc < 3)
    {
        wprintf(L"Usage: Writer.exe <target.exe> <txdhgRecon.dll> [hwid_bin] [hook_groups_hex] [inject_method]\n");
        wprintf(L"\n");
        wprintf(L"Arguments:\n");
        wprintf(L"  <target.exe>        Full path to the target application\n");
        wprintf(L"  <txdhgRecon.dll>    Full path to the payload DLL\n");
        wprintf(L"  [hwid_bin]          Optional .bin file with spoofed HWID data (2700 bytes)\n");
        wprintf(L"  [hook_groups_hex]   Optional hook group bitmask (default: 0x07)\n");
        wprintf(L"  [inject_method]     Optional: ntcreate | apc | manual | (default CreateRemoteThread)\n");
        wprintf(L"\n");
        wprintf(L"Hook Group Bitmasks:\n");
        wprintf(L"  0x00000000 = HOOK_NONE            (no hooks, DLL is inert)\n");
        wprintf(L"  0x00000001 = HOOK_VOLUME          (GetVolumeInformationW/A)\n");
        wprintf(L"  0x00000002 = HOOK_HOSTNAME        (GetComputerNameExW/A)\n");
        wprintf(L"  0x00000004 = HOOK_MAC             (GetAdaptersAddresses/Info)\n");
        wprintf(L"  0x00000008 = HOOK_DISK            (DeviceIoControl storage IOCTL)\n");
        wprintf(L"  0x00000010 = HOOK_FIRMWARE        (GetSystemFirmwareTable SMBIOS/ACPI)\n");
        wprintf(L"  0x00000020 = HOOK_GETPROCADDRESS  (GetProcAddress interception)\n");
        wprintf(L"  0x00000040 = HOOK_REGISTRY        (RegQueryValueExW/A)\n");
        wprintf(L"  0x00000080 = HOOK_WMI             (CoCreateInstance WMI COM)\n");
        wprintf(L"  0x00000100 = HOOK_CPUID           (CPUID VEH trap - highest detection)\n");
        wprintf(L"  0xFFFFFFFF = HOOK_ALL             (every hook enabled)\n");
        wprintf(L"\n");
        wprintf(L"Common Combinations:\n");
        wprintf(L"  0x00000007 = Volume + Hostname + MAC  (low detection, recommended start)\n");
        wprintf(L"  0x000000EF = All except CPUID\n");
        wprintf(L"  0x00000100 = CPUID only\n");
        wprintf(L"\n");
        wprintf(L"Examples:\n");
        wprintf(L"  Writer.exe \"C:\\\\Target.exe\" \"C:\\\\txdhgRecon.dll\"\n");
        wprintf(L"  Writer.exe \"C:\\\\Target.exe\" \"C:\\\\txdhgRecon.dll\" C:\\\\hwid_struct.bin 0x07\n");
        wprintf(L"  Writer.exe \"C:\\\\Target.exe\" \"C:\\\\txdhgRecon.dll\" C:\\\\hwid_struct.bin 0xEF ntcreate\n");
        wprintf(L"  Writer.exe \"C:\\\\Target.exe\" \"C:\\\\txdhgRecon.dll\" C:\\\\hwid_struct.bin 0x07 manual\n");
        return 1;
    }

    const wchar_t* targetPath = argv[1];
    const wchar_t* dllPath    = argv[2];
    const wchar_t* hwidBin    = NULL; // optional .bin file
    DWORD hookGroups = HOOK_LOW_DETECTION; // default 0x07

    int argIdx = 3;
    if (argc >= 4)
    {
        // argv[3] could be hwid_bin or hook_groups_hex.
        // Detect: if it starts with "0x" or is pure hex (0-9,A-F,a-f) and short, treat as hook mask.
        // Otherwise treat as file path.
        const wchar_t* a3 = argv[3];
        BOOL isHex = (a3[0] == L'0' && a3[1] == L'x') ||
                     (a3[0] >= L'0' && a3[0] <= L'9') ||
                     (a3[0] >= L'A' && a3[0] <= L'F') ||
                     (a3[0] >= L'a' && a3[0] <= L'f');
        if (isHex && lstrlenW(a3) <= 10)
        {
            hookGroups = ParseHexDwordW(a3);
            argIdx = 4;
        }
        else
        {
            hwidBin = a3;
            argIdx = 4;
        }
    }

    if (argc >= argIdx + 1)
    {
        const wchar_t* next = argv[argIdx];
        BOOL isHex = (next[0] >= L'0' && next[0] <= L'9') ||
                     (next[0] >= L'A' && next[0] <= L'F') ||
                     (next[0] >= L'a' && next[0] <= L'f') ||
                     (next[0] == L'0' && next[1] == L'x');
        if (isHex && lstrlenW(next) <= 10)
        {
            hookGroups = ParseHexDwordW(next);
            argIdx++;
        }
    }

    const wchar_t* injectFlag = L""; // default: no flag = CreateRemoteThread
    if (argc >= argIdx + 1)
    {
        if (IsInjectMethodFlag(argv[argIdx], L"ntcreate"))
            injectFlag = L"--ntcreate";
        else if (IsInjectMethodFlag(argv[argIdx], L"apc"))
            injectFlag = L"--apc";
        else if (IsInjectMethodFlag(argv[argIdx], L"manual"))
            injectFlag = L"--manual";
        else
            injectFlag = L""; // unknown -> default
    }

    // -----------------------------------------------------------------
    // Step 1: Read optional HWID bin file
    // -----------------------------------------------------------------
    BYTE hwidData[4096] = { 0 };
    DWORD hwidDataSize = 0;

    if (hwidBin)
    {
        HANDLE hFile = CreateFileW(
            hwidBin, GENERIC_READ, FILE_SHARE_READ, NULL,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE)
        {
            DWORD fileSize = GetFileSize(hFile, NULL);
            if (fileSize > 0 && fileSize <= sizeof(hwidData))
            {
                DWORD read = 0;
                if (ReadFile(hFile, hwidData, fileSize, &read, NULL) && read == fileSize)
                    hwidDataSize = read;
                else
                    wprintf(L"[!] Failed to read hwid_bin: %lu\n", GetLastError());
            }
            else
            {
                wprintf(L"[!] hwid_bin size %lu invalid (must be 1-%lu bytes)\n",
                        fileSize, sizeof(hwidData));
            }
            CloseHandle(hFile);
        }
        else
        {
            wprintf(L"[!] Could not open hwid_bin: %lu (creating zero-filled blocks)\n",
                    GetLastError());
        }
    }

    // -----------------------------------------------------------------
    // Step 2: Create ALL shared-memory blocks (4 HWID + 1 config)
    // -----------------------------------------------------------------
    DWORD hwIdBlockSize = hwidDataSize ? hwidDataSize : 4096;

    for (int i = 0; i < HWID_SHARED_NAMES_COUNT; i++)
    {
        if (!CreateSharedBlock(g_hwidSharedNames[i],
                               hwidBin ? hwidData : NULL,
                               hwidDataSize, hwIdBlockSize))
        {
            CleanupAll();
            return 1;
        }
    }

    if (!CreateSharedBlock(SHARED_MAP_NAME, &hookGroups, sizeof(DWORD), 4096))
    {
        CleanupAll();
        return 1;
    }

    wprintf(L"[+] Hook groups mask: 0x%08X\n", hookGroups);

    // -----------------------------------------------------------------
    // Job object: tie target lifetime to Writer. When Writer exits
    // (normally or force-killed), the target is killed automatically.
    // -----------------------------------------------------------------
    g_job = CreateJobObjectW(NULL, NULL);
    if (g_job)
    {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = { 0 };
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(g_job, JobObjectExtendedLimitInformation,
                                     &jeli, sizeof(jeli)))
        {
            wprintf(L"[!] SetInformationJobObject failed: %lu (target won't die on Writer exit)\n",
                    GetLastError());
            CloseHandle(g_job);
            g_job = NULL;
        }
    }

    // -----------------------------------------------------------------
    // Step 3: Launch target SUSPENDED (Writer owns this process)
    // -----------------------------------------------------------------
    STARTUPINFOW si = { 0 };
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = { 0 };

    wchar_t cmdline[MAX_PATH * 2] = { 0 };
    _snwprintf_s(cmdline, _countof(cmdline), _TRUNCATE, L"\"%s\"", targetPath);

    if (!CreateProcessW(
            targetPath, cmdline, NULL, NULL, FALSE,
            CREATE_SUSPENDED, NULL, NULL, &si, &pi))
    {
        wprintf(L"[!] CreateProcessW failed: %lu\n", GetLastError());
        if (g_job) { CloseHandle(g_job); g_job = NULL; }
        CleanupAll();
        return 1;
    }

    DWORD targetPid = GetProcessId(pi.hProcess);
    DWORD targetTid = GetThreadId(pi.hThread);
    wprintf(L"[+] Target launched suspended: PID=%lu, TID=%lu\n",
            targetPid, targetTid);

    // Assign target to job so it dies when Writer exits
    if (g_job)
    {
        if (!AssignProcessToJobObject(g_job, pi.hProcess))
        {
            wprintf(L"[!] AssignProcessToJobObject failed: %lu\n", GetLastError());
        }
    }

    // -----------------------------------------------------------------
    // Step 4: Call injector with the PID we just created + DLL path
    // -----------------------------------------------------------------
    wchar_t injectorCmd[MAX_PATH * 2] = { 0 };
    if (injectFlag[0] != L'\0')
        _snwprintf_s(injectorCmd, _countof(injectorCmd), _TRUNCATE,
                     L"\"IdigsRecon.exe\" -inject-pid %lu \"%s\" %s",
                     targetPid, dllPath, injectFlag);
    else
        _snwprintf_s(injectorCmd, _countof(injectorCmd), _TRUNCATE,
                     L"\"IdigsRecon.exe\" -inject-pid %lu \"%s\"",
                     targetPid, dllPath);

    wprintf(L"[+] Running injector: %ls\n", injectorCmd);

    STARTUPINFOW si2 = { 0 };
    si2.cb = sizeof(si2);
    PROCESS_INFORMATION piInjector = { 0 };

    if (!CreateProcessW(
            L"IdigsRecon.exe", injectorCmd, NULL, NULL, FALSE,
            0, NULL, NULL, &si2, &piInjector))
    {
        wprintf(L"[!] Injector launch failed: %lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (g_job) { CloseHandle(g_job); g_job = NULL; }
        CleanupAll();
        return 1;
    }

    wprintf(L"[+] Waiting for injector to finish...\n");

    // -----------------------------------------------------------------
    // Step 5: Wait for injector, resume target on success, kill on fail
    // -----------------------------------------------------------------
    WaitForSingleObject(piInjector.hProcess, INFINITE);

    DWORD injectorExitCode = 0;
    GetExitCodeProcess(piInjector.hProcess, &injectorExitCode);
    CloseHandle(piInjector.hThread);
    CloseHandle(piInjector.hProcess);

    if (injectorExitCode == 0)
    {
        // Wait for the injected DLL to signal that hooks are installed.
        // The DLL creates Global\MS_EVT_SYNC_<pid^XOR_KEY> and signals it
        // at the end of InitializePayload, after HookHostAPIsByGroups runs.
        // This avoids a race where the target's main thread calls a hooked
        // API before the worker thread has finished installing IAT hooks.
        wchar_t syncEventName[MAX_PATH];
        _snwprintf_s(syncEventName, _countof(syncEventName), _TRUNCATE,
                     L"Global\\MS_EVT_SYNC_%08lx", targetPid ^ XOR_KEY);

        HANDLE hSyncEvent = NULL;
        for (int i = 0; i < 200; i++)
        {
            hSyncEvent = OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, syncEventName);
            if (hSyncEvent)
                break;
            Sleep(100);
        }

        if (hSyncEvent)
        {
            DWORD waitResult = WaitForSingleObject(hSyncEvent, 10000);
            if (waitResult == WAIT_OBJECT_0)
                wprintf(L"[+] DLL signaled hooks installed\n");
            else
                wprintf(L"[!] Timed out waiting for hook-install signal (resuming anyway)\n");
            CloseHandle(hSyncEvent);
        }
        else
        {
            wprintf(L"[!] Could not open sync event (resuming anyway)\n");
        }

        wprintf(L"[+] Injection successful. Resuming target...\n");
        ResumeThread(pi.hThread);
    }
    else
    {
        wprintf(L"[!] Injection failed (exit code %lu). Killing target...\n",
                injectorExitCode);
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (g_job) { CloseHandle(g_job); g_job = NULL; }
        CleanupAll();
        wprintf(L"[+] Writer done.\n");
        return 1;
    }

    // -----------------------------------------------------------------
    // Step 6: Keep Writer alive while target runs so shared memory
    // blocks stay valid for the injected DLL to read. Writer owns the
    // named file-mapping handles; if Writer exits, the sections are
    // destroyed and the DLL can't read them.
    // -----------------------------------------------------------------
    wprintf(L"[+] Writer keeping shared memory alive. Waiting for target to exit...\n");
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD targetExitCode = 0;
    GetExitCodeProcess(pi.hProcess, &targetExitCode);
    wprintf(L"[+] Target exited with code %lu\n", targetExitCode);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (g_job) { CloseHandle(g_job); g_job = NULL; }
    CleanupAll();

    wprintf(L"[+] Writer done.\n");
    return 0;
}