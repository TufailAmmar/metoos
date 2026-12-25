// Writer.cpp — Launches target suspended, creates shared-memory config,
// calls injector with PID automatically, resumes target on success.
// Build: cl Writer.cpp /link /OUT:Writer.exe

#include <windows.h>
#include <stdio.h>

#define SHARED_MAP_NAME L"Local\\MS_RPC_SSP_SHARED"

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

// Common combinations
#define HOOK_LOW_DETECTION      (HOOK_VOLUME | HOOK_HOSTNAME | HOOK_MAC)   // 0x07
#define HOOK_ALL_EXCEPT_CPUID   (HOOK_ALL & ~HOOK_CPUID)                   // all except bit 0x100

// Simple hex string -> DWORD parser (replaces wcstoul to avoid CRT dependency)
static DWORD ParseHexDwordW(const wchar_t* s)
{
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

int wmain(int argc, wchar_t* argv[])
{
    if (argc < 3)
    {
        wprintf(L"Usage: Writer.exe <target.exe> <txdhgRecon.dll> [hook_groups_hex] [inject_method]\n");
        wprintf(L"\n");
        wprintf(L"Arguments:\n");
        wprintf(L"  <target.exe>        Full path to the target application\n");
        wprintf(L"  <txdhgRecon.dll>    Full path to the payload DLL\n");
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
        wprintf(L"  Writer.exe \"C:\\Target.exe\" \"C:\\txdhgRecon.dll\"\n");
        wprintf(L"  Writer.exe \"C:\\Target.exe\" \"C:\\txdhgRecon.dll\" 0x07\n");
        wprintf(L"  Writer.exe \"C:\\Target.exe\" \"C:\\txdhgRecon.dll\" 0xEF ntcreate\n");
        wprintf(L"  Writer.exe \"C:\\Target.exe\" \"C:\\txdhgRecon.dll\" 0x07 manual\n");
        return 1;
    }

    const wchar_t* targetPath = argv[1];
    const wchar_t* dllPath    = argv[2];
    DWORD hookGroups = HOOK_LOW_DETECTION; // default 0x07

    if (argc >= 4)
        hookGroups = ParseHexDwordW(argv[3]);

    const wchar_t* injectFlag = L""; // default: no flag = CreateRemoteThread
    if (argc >= 5)
    {
        if (lstrcmpiW(argv[4], L"ntcreate") == 0)
            injectFlag = L"--ntcreate";
        else if (lstrcmpiW(argv[4], L"apc") == 0)
            injectFlag = L"--apc";
        else if (lstrcmpiW(argv[4], L"manual") == 0)
            injectFlag = L"--manual";
        else
            injectFlag = L""; // unknown -> default
    }

    // -----------------------------------------------------------------
    // Step 1: Create control shared memory (hook group config)
    // -----------------------------------------------------------------
    HANDLE hMap = CreateFileMappingW(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096,
        SHARED_MAP_NAME);

    if (!hMap)
    {
        wprintf(L"[!] CreateFileMappingW failed: %lu\n", GetLastError());
        return 1;
    }

    LPVOID pView = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
    if (!pView)
    {
        wprintf(L"[!] MapViewOfFile failed: %lu\n", GetLastError());
        CloseHandle(hMap);
        return 1;
    }

    *(DWORD*)pView = hookGroups;
    wprintf(L"[+] Shared memory created: %ls (hook groups = 0x%08X)\n",
            SHARED_MAP_NAME, hookGroups);

    // -----------------------------------------------------------------
    // Step 2: Launch target SUSPENDED (Writer owns this process)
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
        UnmapViewOfFile(pView);
        CloseHandle(hMap);
        return 1;
    }

    DWORD targetPid = GetProcessId(pi.hProcess);
    DWORD targetTid = GetProcessId(pi.hThread);
    wprintf(L"[+] Target launched suspended: PID=%lu, TID=%lu\n",
            targetPid, targetTid);

    // -----------------------------------------------------------------
    // Step 3: Call injector with the PID we just created + DLL path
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
        UnmapViewOfFile(pView);
        CloseHandle(hMap);
        return 1;
    }

    wprintf(L"[+] Waiting for injector to finish...\n");

    // -----------------------------------------------------------------
    // Step 4: Wait for injector, resume target on success, kill on fail
    // -----------------------------------------------------------------
    WaitForSingleObject(piInjector.hProcess, INFINITE);

    DWORD injectorExitCode = 0;
    GetExitCodeProcess(piInjector.hProcess, &injectorExitCode);
    CloseHandle(piInjector.hThread);
    CloseHandle(piInjector.hProcess);

    if (injectorExitCode == 0)
    {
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
        UnmapViewOfFile(pView);
        CloseHandle(hMap);
        wprintf(L"[+] Writer done.\n");
        return 1;
    }

    // -----------------------------------------------------------------
    // Step 5: Keep Writer alive while target runs so shared memory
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
    UnmapViewOfFile(pView);
    CloseHandle(hMap);

    wprintf(L"[+] Writer done.\n");
    return 0;
}
