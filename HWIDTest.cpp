// HWIDTest.cpp — x86 console app to test HWID spoofing hooks
// Reads all hardware IDs via real Windows APIs.
// Build: cl HWIDTest.cpp /link /OUT:HWIDTest.exe /SUBSYSTEM:CONSOLE
//
// Usage:
//   HWIDTest.exe                    (reads real HWID, no DLL)
//   With DLL injected via Writer:   shows spoofed HWID from shared memory

// Required for IP_ADAPTER_ADDRESSES / PIP_ADAPTER_ADDRESSES (Vista+)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>

#pragma comment(lib, "iphlpapi.lib")

// ============================================================
// Helpers
// ============================================================

static void PrintHexDump(const BYTE* data, DWORD len)
{
    for (DWORD i = 0; i < len; i++)
        printf("%02X", data[i]);
}

static void PrintWStr(const WCHAR* s, DWORD maxChars)
{
    if (!s) { printf("(null)"); return; }
    for (DWORD i = 0; i < maxChars && s[i]; i++)
        putwchar(s[i]);
}

// ============================================================
// 1. Volume Serial (GetVolumeInformationW)
// ============================================================

static void TestVolumeSerial(void)
{
    WCHAR volName[MAX_PATH] = {0};
    WCHAR fsName[MAX_PATH] = {0};
    DWORD serial = 0, maxCompLen = 0, fsFlags = 0;

    BOOL ok = GetVolumeInformationW(
        L"C:\\", volName, MAX_PATH, &serial,
        &maxCompLen, &fsFlags, fsName, MAX_PATH);

    printf("[VolumeSerial] GetVolumeInformationW(C:\\\\\\)\n");
    printf("  ok=%d  Serial=0x%08X  FS=%ls  Label=%ls\n",
           ok, serial, fsName, volName);
}

// ============================================================
// 2. Computer Name (GetComputerNameExW)
// ============================================================

static void TestComputerName(void)
{
    WCHAR name[MAX_PATH] = {0};
    DWORD size = MAX_PATH;

    BOOL ok = GetComputerNameExW(ComputerNamePhysicalDnsHostname, name, &size);
    printf("[ComputerName] GetComputerNameExW(PhysicalDnsHostname)\n");
    printf("  ok=%d  Name=", ok);
    PrintWStr(name, size);
    printf("\n");

    ok = GetComputerNameExW(ComputerNameNetBIOS, name, &size);
    printf("  NetBIOS: ok=%d  Name=", ok);
    PrintWStr(name, size);
    printf("\n");
}

// ============================================================
// 3. MAC Addresses (GetAdaptersAddresses)
// ============================================================

static void TestMacAddresses(void)
{
    ULONG outBufLen = 15000;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
    if (!addrs) { printf("[MAC] malloc failed\n"); return; }

    DWORD ret = GetAdaptersAddresses(AF_UNSPEC, 0, NULL, addrs, &outBufLen);
    if (ret == ERROR_BUFFER_OVERFLOW)
    {
        free(addrs);
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(outBufLen);
        if (!addrs) { printf("[MAC] malloc2 failed\n"); return; }
        ret = GetAdaptersAddresses(AF_UNSPEC, 0, NULL, addrs, &outBufLen);
    }

    printf("[MAC] GetAdaptersAddresses\n");
    printf("  ret=%lu\n", ret);

    for (PIP_ADAPTER_ADDRESSES cur = addrs; cur; cur = cur->Next)
    {
        printf("  Adapter: %ls\n", cur->FriendlyName ? cur->FriendlyName : L"(none)");
        printf("    Description: %ls\n", cur->Description ? cur->Description : L"(none)");

        for (PIP_ADAPTER_UNICAST_ADDRESS ua = cur->FirstUnicastAddress; ua; ua = ua->Next)
        {
            if (ua->Address.lpSockaddr->sa_family == AF_INET)
            {
                struct sockaddr_in* sin = (struct sockaddr_in*)ua->Address.lpSockaddr;
                char ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
                printf("    IPv4: %s\n", ip);
            }
        }

        if (cur->PhysicalAddressLength > 0)
        {
            printf("    MAC: ");
            for (DWORD i = 0; i < cur->PhysicalAddressLength; i++)
                printf("%02X%s", cur->PhysicalAddress[i],
                       i < cur->PhysicalAddressLength - 1 ? ":" : "");
            printf("\n");
        }
    }

    free(addrs);
}

// ============================================================
// 4. BIOS / Firmware (GetSystemFirmwareTable)
// ============================================================

static void TestFirmwareTable(void)
{
    // 'RSMB' = SMBIOS table
    DWORD size = GetSystemFirmwareTable('RSMB', 0, NULL, 0);
    printf("[Firmware] GetSystemFirmwareTable(RSMB)\n");
    printf("  TableSize=%lu\n", size);

    if (size > 0)
    {
        BYTE* buf = (BYTE*)malloc(size);
        if (buf)
        {
            DWORD got = GetSystemFirmwareTable('RSMB', 0, buf, size);
            printf("  Got=%lu  FirstBytes=", got);
            PrintHexDump(buf, got > 16 ? 16 : got);
            printf("\n");
            free(buf);
        }
    }
}

// ============================================================
// 5. Disk Serial via DeviceIoControl (IOCTL_STORAGE_QUERY_PROPERTY)
// ============================================================

static void TestDiskSerial(void)
{
    HANDLE hDisk = CreateFileW(
        L"\\\\.\\PhysicalDrive0", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_EXISTING, 0, NULL);

    printf("[Disk] DeviceIoControl(PhysicalDrive0)\n");

    if (hDisk == INVALID_HANDLE_VALUE)
    {
        printf("  CreateFileW failed: %lu\n", GetLastError());
        return;
    }

    STORAGE_PROPERTY_QUERY query = {0};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;

    BYTE buf[4096] = {0};
    DWORD returned = 0;

    BOOL ok = DeviceIoControl(
        hDisk, IOCTL_STORAGE_QUERY_PROPERTY,
        &query, sizeof(query),
        buf, sizeof(buf),
        &returned, NULL);

    if (ok)
    {
        PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
        printf("  ok=%d  Version=%lu  Size=%lu\n", ok, desc->Version, desc->Size);

        if (desc->SerialNumberOffset > 0)
        {
            char* serial = (char*)(buf + desc->SerialNumberOffset);
            printf("  SerialNumber: %s\n", serial);
        }
        if (desc->ProductIdOffset > 0)
        {
            char* product = (char*)(buf + desc->ProductIdOffset);
            printf("  ProductId: %s\n", product);
        }
        if (desc->VendorIdOffset > 0)
        {
            char* vendor = (char*)(buf + desc->VendorIdOffset);
            printf("  VendorId: %s\n", vendor);
        }
    }
    else
    {
        printf("  DeviceIoControl failed: %lu\n", GetLastError());
    }

    CloseHandle(hDisk);
}

// ============================================================
// 6. Machine GUID (Registry)
// ============================================================

static void TestMachineGuid(void)
{
    HKEY hKey;
    LONG ret = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography",
        0, KEY_READ, &hKey);

    printf("[MachineGuid] RegQueryValueEx(MachineGuid)\n");

    if (ret == ERROR_SUCCESS)
    {
        WCHAR guid[128] = {0};
        DWORD size = sizeof(guid);
        ret = RegQueryValueExW(hKey, L"MachineGuid", NULL, NULL, (LPBYTE)guid, &size);
        if (ret == ERROR_SUCCESS)
        {
            printf("  ok  Guid=");
            PrintWStr(guid, 128);
            printf("\n");
        }
        else
        {
            printf("  RegQueryValueExW failed: %lu\n", ret);
        }
        RegCloseKey(hKey);
    }
    else
    {
        printf("  RegOpenKeyExW failed: %lu\n", ret);
    }
}

// ============================================================
// main
// ============================================================

int wmain(int argc, wchar_t* argv[])
{
    BOOL showAll = TRUE;

    if (argc > 1)
    {
        if (lstrcmpiW(argv[1], L"volume") == 0) showAll = FALSE, TestVolumeSerial();
        else if (lstrcmpiW(argv[1], L"computer") == 0) showAll = FALSE, TestComputerName();
        else if (lstrcmpiW(argv[1], L"mac") == 0) showAll = FALSE, TestMacAddresses();
        else if (lstrcmpiW(argv[1], L"firmware") == 0) showAll = FALSE, TestFirmwareTable();
        else if (lstrcmpiW(argv[1], L"disk") == 0) showAll = FALSE, TestDiskSerial();
        else if (lstrcmpiW(argv[1], L"registry") == 0) showAll = FALSE, TestMachineGuid();
        else { printf("Unknown category: %ls\n", argv[1]); return 1; }
    }

    if (showAll)
    {
        printf("========================================\n");
        printf("  HWID TEST — Real hardware fingerprints\n");
        printf("========================================\n\n");

        TestVolumeSerial();
        printf("\n");

        TestComputerName();
        printf("\n");

        TestMacAddresses();
        printf("\n");

        TestFirmwareTable();
        printf("\n");

        TestDiskSerial();
        printf("\n");

        TestMachineGuid();
    }

    return 0;
}
