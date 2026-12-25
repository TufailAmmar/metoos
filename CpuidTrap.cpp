// CpuidTrap.cpp — x86 CPUID instruction spoofing via VEH + Trap Flag
//
// CPUID is a raw x86 instruction (0F A2), not a callable API, so IAT hooking
// cannot intercept it. This file uses a Vectored Exception Handler with the
// x86 Trap Flag (TF) to single-step threads, detect CPUID execution, and
// overwrite EAX/EBX/ECX/EDX with values from the shared-memory HWID cache.
//
// Build: cl /D_M_IX86 /c CpuidTrap.cpp   (x86 only)

#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>

#if !defined(_M_IX86)
#error "CpuidTrap.cpp is x86-only"
#endif

// CRT replacements are defined in txdhgRecon_fixed.cpp (linked together).
extern "C" {
    void* __cdecl memcpy(void* dst, const void* src, size_t n);
    void* __cdecl memset(void* dst, int c, size_t n);
}

// CPUID instruction opcode: 0F A2
#define CPUID_OPCODE1 0x0F
#define CPUID_OPCODE2 0xA2

// Trap Flag bit in EFLAGS
#define EFLAGS_TF 0x100

#define MAX_TRAPPED_THREADS 64

// Forward declarations — the host DLL (txdhgRecon_fixed.cpp) owns the cache.
struct HWID_SHARED_MEM;

// Pointers to the cache owned by txdhgRecon_fixed.cpp (set via CpuidTrapSetCache)
static HWID_SHARED_MEM* g_pCpuidHwidCache = NULL;
static BOOL*            g_pCpuidHwidCached = NULL;

static BOOL    g_cpuidTrapInstalled = FALSE;
static PVOID   g_cpuidVeHandle = NULL;
static DWORD   g_cpuidTrapThreadId = 0;

// Track which threads have TF set so we don't trap the same thread twice
static DWORD   g_trappedThreadIds[MAX_TRAPPED_THREADS] = { 0 };
static int     g_trappedThreadCount = 0;

// Call this from txdhgRecon_fixed.cpp after ReadHwidSharedMemory() to link the cache.
extern "C" void WINAPI CpuidTrapSetCache(HWID_SHARED_MEM* pCache, BOOL* pCached)
{
    g_pCpuidHwidCache = pCache;
    g_pCpuidHwidCached = pCached;
}

// Parse a WCHAR hex string (e.g. L"000206A7") into a DWORD.
static DWORD ParseHwidHex(const WCHAR* szHex)
{
    if (!szHex || !szHex[0])
        return 0;
    DWORD val = 0;
    for (int i = 0; szHex[i]; i++)
    {
        WCHAR c = szHex[i];
        if (c >= L'0' && c <= L'9')
            val = (val << 4) | (DWORD)(c - L'0');
        else if (c >= L'A' && c <= L'F')
            val = (val << 4) | (DWORD)(c - L'A' + 10);
        else if (c >= L'a' && c <= L'f')
            val = (val << 4) | (DWORD)(c - L'a' + 10);
        else
            break;
    }
    return val;
}

// Copy up to n WCHARs from source into a byte buffer as raw bytes (little-endian WCHARs).
static void CopyWcharBytes(PVOID pDst, size_t dstSize, const WCHAR* pSrc, size_t nChars)
{
    if (!pDst || !pSrc || dstSize == 0 || nChars == 0)
        return;

    size_t copyBytes = nChars * sizeof(WCHAR);
    if (copyBytes > dstSize)
        copyBytes = dstSize;

    memcpy(pDst, pSrc, copyBytes);
}

// Overwrite EAX/EBX/ECX/EDX with spoofed values from the shared-memory cache.
// HWID_SHARED_MEM is forward-declared (incomplete type), so we access fields
// by byte offset matching txdhgRecon_fixed.cpp's struct layout:
//   CPU_ID    at offset 0x388 (WCHAR[32])
//   CPU_Name  at offset 0x3C8 (WCHAR[128])
static void SpoofCpuidRegisters(CONTEXT* ctx)
{
    if (!ctx || !g_pCpuidHwidCache || !g_pCpuidHwidCached || !*g_pCpuidHwidCached)
        return;

    BYTE* base = (BYTE*)g_pCpuidHwidCache;
    WCHAR* cpuId = (WCHAR*)(base + 0x388);
    WCHAR* cpuName = (WCHAR*)(base + 0x3C8);

    // EAX <- CPU_ID (parsed as hex). This is the most commonly checked leaf (e.g. 0x00000001).
    ctx->Eax = ParseHwidHex(cpuId);

    // EBX/ECX/EDX <- first 12 characters of CPU_Name split across the three registers
    // (4 chars per register, treated as raw bytes). This covers the start of the brand string.
    if (cpuName && cpuName[0])
    {
        CopyWcharBytes(&ctx->Ebx, sizeof(ctx->Ebx), cpuName, 4);
        CopyWcharBytes(&ctx->Ecx, sizeof(ctx->Ecx), cpuName + 4, 4);
        CopyWcharBytes(&ctx->Edx, sizeof(ctx->Edx), cpuName + 8, 4);
    }
}

// Vectored exception handler — traps single-step exceptions and checks for CPUID.
// Process-wide: catches exceptions from ALL threads that have TF set.
static LONG WINAPI CpuidVectoredHandler(PEXCEPTION_POINTERS pExceptionInfo)
{
    if (!pExceptionInfo || !pExceptionInfo->ContextRecord ||
        !pExceptionInfo->ExceptionRecord)
    {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    // Only handle single-step (trap flag) exceptions
    if (pExceptionInfo->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;

    PCONTEXT ctx = pExceptionInfo->ContextRecord;

    // Single-step fires *after* the instruction completes, so CPUID is at EIP - 2.
    BYTE* pEip = (BYTE*)(ctx->Eip - 2);

    // Basic read safety: if the address looks invalid, don't dereference.
    BOOL isCpuid = FALSE;
    if (pEip && !IsBadReadPtr(pEip, 2))
    {
        isCpuid = (pEip[0] == CPUID_OPCODE1 && pEip[1] == CPUID_OPCODE2);
    }

    if (isCpuid)
    {
        // Spoof the registers, then RE-ENABLE TF so we keep single-stepping
        // and can catch the next CPUID instruction wherever it appears.
        SpoofCpuidRegisters(ctx);
        ctx->EFlags |= EFLAGS_TF;   // keep trap flag set
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // Not CPUID — re-enable TF so we keep single-stepping and can catch
    // the next CPUID instruction wherever it appears.
    ctx->EFlags |= EFLAGS_TF;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static BOOL IsThreadTrapped(DWORD threadId)
{
    for (int i = 0; i < g_trappedThreadCount; i++)
    {
        if (g_trappedThreadIds[i] == threadId)
            return TRUE;
    }
    return FALSE;
}

static void MarkThreadTrapped(DWORD threadId)
{
    if (g_trappedThreadCount < MAX_TRAPPED_THREADS && !IsThreadTrapped(threadId))
    {
        g_trappedThreadIds[g_trappedThreadCount++] = threadId;
    }
}

// Set the Trap Flag on a specific thread by suspending it, modifying EFlags,
// and resuming it.
static BOOL SetThreadTrapFlag(HANDLE hThread)
{
    CONTEXT ctx = { 0 };
    ctx.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(hThread, &ctx))
        return FALSE;

    ctx.EFlags |= EFLAGS_TF;
    return SetThreadContext(hThread, &ctx);
}

// Enable the Trap Flag on the current thread so single-step exceptions begin.
static BOOL EnableCurrentThreadTrapFlag(void)
{
#if defined(_M_IX86)
    // pushfd; or dword ptr [esp], 0x100; popfd  — sets TF on the current thread.
    __asm
    {
        pushfd
        or dword ptr [esp], EFLAGS_TF
        popfd
    }
#endif
    return TRUE;
}

// Install the CPUID trap on the current thread: register VEH and set TF.
// Call this once from PayloadWorkerThread/InitializePayload after CpuidTrapSetCache.
extern "C" BOOL WINAPI InstallCpuidTrap(void)
{
    if (g_cpuidTrapInstalled)
        return TRUE;

    g_cpuidVeHandle = AddVectoredExceptionHandler(1, CpuidVectoredHandler);
    if (!g_cpuidVeHandle)
        return FALSE;

    g_cpuidTrapThreadId = GetCurrentThreadId();

    // Set TF so the first single-step exception fires almost immediately.
    EnableCurrentThreadTrapFlag();
    MarkThreadTrapped(g_cpuidTrapThreadId);

    g_cpuidTrapInstalled = TRUE;
    return TRUE;
}

// Install the CPUID trap on ALL existing threads in the current process.
// The VEH is process-wide, so once TF is set on a thread, the handler will
// catch CPUID executions on that thread. New threads created after this call
// will NOT be trapped unless InstallCpuidTrapOnAllThreads is called again.
extern "C" BOOL WINAPI InstallCpuidTrapOnAllThreads(void)
{
    if (!g_cpuidTrapInstalled)
        return FALSE; // VEH must be registered first via InstallCpuidTrap

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE)
        return FALSE;

    THREADENTRY32 te = { 0 };
    te.dwSize = sizeof(te);

    if (Thread32First(hSnapshot, &te))
    {
        do
        {
            // Only threads in our own process, not already trapped
            if (te.th32OwnerProcessID == GetCurrentProcessId() &&
                !IsThreadTrapped(te.th32ThreadID))
            {
                HANDLE hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID);
                if (hThread)
                {
                    // Suspend so we can safely modify EFlags
                    if (SuspendThread(hThread) != (DWORD)-1)
                    {
                        if (SetThreadTrapFlag(hThread))
                        {
                            MarkThreadTrapped(te.th32ThreadID);
                        }
                        ResumeThread(hThread);
                    }
                    CloseHandle(hThread);
                }
            }
        } while (Thread32Next(hSnapshot, &te));
    }

    CloseHandle(hSnapshot);
    return TRUE;
}

// Remove the VEH. TF is left as-is; threads will stop single-stepping
// once the VEH is gone because no handler re-enables it.
extern "C" void WINAPI UninstallCpuidTrap(void)
{
    if (g_cpuidVeHandle)
    {
        RemoveVectoredExceptionHandler(g_cpuidVeHandle);
        g_cpuidVeHandle = NULL;
    }
    g_cpuidTrapInstalled = FALSE;
    g_trappedThreadCount = 0;
    for (int i = 0; i < MAX_TRAPPED_THREADS; i++)
        g_trappedThreadIds[i] = 0;
}
