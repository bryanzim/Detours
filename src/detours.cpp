//////////////////////////////////////////////////////////////////////////////
//
//  Core Detours Functionality (detours.cpp of detours.lib)
//
//  Microsoft Research Detours Package, Version 4.0.1
//
//  Copyright (c) Microsoft Corporation.  All rights reserved.
//


// #define DETOUR_DEBUG 1
#define DETOURS_INTERNAL
#include "detours.h"

#include <array>
#include <cstddef>
#include <cstring>

#if DETOURS_VERSION != 0x4c0c1U // 0xMAJORcMINORcPATCH
#error detours.h version mismatch
#endif

#define NOTHROW

//////////////////////////////////////////////////////////////////////////////
//

#ifdef _DEBUG
extern "C" IMAGE_DOS_HEADER __ImageBase;
int Detour_AssertExprWithFunctionName(int reportType, const char* filename, int linenumber, const char* FunctionName, const char* msg)
{
    int nRet{ 0 };
    DWORD dwLastError{ GetLastError() };
    std::array<CHAR, MAX_PATH * 2> szModuleNameWithFunctionName{};
    szModuleNameWithFunctionName[0] = 0U;
    GetModuleFileNameA(reinterpret_cast<HMODULE>(&__ImageBase), szModuleNameWithFunctionName.data(), static_cast<DWORD>(szModuleNameWithFunctionName.size()));
    StringCchCatNA(szModuleNameWithFunctionName.data(), szModuleNameWithFunctionName.size(), ",", szModuleNameWithFunctionName.size() - std::strlen(szModuleNameWithFunctionName.data()) - 1);
    StringCchCatNA(szModuleNameWithFunctionName.data(), szModuleNameWithFunctionName.size(), FunctionName, szModuleNameWithFunctionName.size() - std::strlen(szModuleNameWithFunctionName.data()) - 1);
    SetLastError(dwLastError);
    nRet = _CrtDbgReport(reportType, filename, linenumber, szModuleNameWithFunctionName.data(), msg);
    SetLastError(dwLastError);
    return nRet;
}
#endif // _DEBUG

//////////////////////////////////////////////////////////////////////////////
//
struct _DETOUR_ALIGN
{
#if defined(DETOURS_ARM64) || defined(_M_ARM64EC)
    BYTE obTarget{};
    BYTE obTrampoline{};
#else
    BYTE obTarget : 3;
    BYTE obTrampoline : 5;
#endif
};

#if defined(DETOURS_ARM64) || defined(_M_ARM64EC)
C_ASSERT(sizeof(_DETOUR_ALIGN) == 2);
#else
C_ASSERT(sizeof(_DETOUR_ALIGN) == 1);
#endif

//////////////////////////////////////////////////////////////////////////////
//
// Region reserved for system DLLs, which cannot be used for trampolines.
//
static PVOID s_pSystemRegionLowerBound{ reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(0x70000000U)) };
static PVOID s_pSystemRegionUpperBound{ reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(0x80000000U)) };

//////////////////////////////////////////////////////////////////////////////
//
[[nodiscard]] static bool detour_is_imported(PBYTE pbCode, PBYTE pbAddress)
{
    MEMORY_BASIC_INFORMATION mbi{};
    if ((VirtualQuery(reinterpret_cast<PVOID>(pbCode), &mbi, sizeof(mbi)) == 0U) ||
        (mbi.AllocationBase == nullptr))
    {
        return false;
    }
    __try
    {
        PIMAGE_DOS_HEADER const pDosHeader{ static_cast<PIMAGE_DOS_HEADER>(mbi.AllocationBase) };
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            return false;
        }

        PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                          pDosHeader->e_lfanew) };
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
        {
            return false;
        }

        if ((pbAddress >= (reinterpret_cast<PBYTE>(pDosHeader) +
                          pNtHeader->OptionalHeader
                              .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]
                              .VirtualAddress)) &&
            (pbAddress < (reinterpret_cast<PBYTE>(pDosHeader) +
                          pNtHeader->OptionalHeader
                              .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]
                              .VirtualAddress +
                          pNtHeader->OptionalHeader
                              .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]
                              .Size)))
        {
            return true;
        }
    }
#if defined(_MSC_VER) && !defined(__clang__)
#pragma prefast(suppress : 28940, "A bad pointer means this probably isn't a PE header.")
#endif
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        return false;
    }
    return false;
}

[[nodiscard]] inline constexpr ULONG_PTR detour_2gb_below(ULONG_PTR address) noexcept
{
    return (address > static_cast<ULONG_PTR>(0x7ff80000U)) ? address - 0x7ff80000U : 0x80000U;
}

[[nodiscard]] inline constexpr ULONG_PTR detour_2gb_above(ULONG_PTR address) noexcept
{
#if defined(DETOURS_64BIT)
    return (address < static_cast<ULONG_PTR>(0xffffffff80000000ULL)) ? address + 0x7ff80000U : static_cast<ULONG_PTR>(0xfffffffffff80000ULL);
#else
    return (address < static_cast<ULONG_PTR>(0x80000000U)) ? address + 0x7ff80000U : static_cast<ULONG_PTR>(0xfff80000U);
#endif
}

#ifdef DETOURS_X64
[[nodiscard]] static BOOL detour_is_ec_code(PBYTE pbCode)
{
    using PF_RTL_IS_EC_CODE = BOOLEAN(NTAPI*)(_In_ DWORD64 CodePointer);

    const DWORD dwLastError{ GetLastError() };
    HMODULE const hKernel32{ GetModuleHandleW(L"kernel32.dll") };
    PF_RTL_IS_EC_CODE const pfnRtlIsEcCode{ hKernel32 != nullptr
                                           ? reinterpret_cast<PF_RTL_IS_EC_CODE>(GetProcAddress(hKernel32, "RtlIsEcCode"))
                                           : nullptr };
    const BOOL fEcCode{ (pfnRtlIsEcCode != nullptr) && (pfnRtlIsEcCode(reinterpret_cast<DWORD64>(pbCode))) };
    SetLastError(dwLastError);
    return fEcCode;
}
#endif // DETOURS_X64

///////////////////////////////////////////////////////////////////////// X86.
//
#ifdef DETOURS_X86

struct _DETOUR_TRAMPOLINE
{
    BYTE rbCode[30];         // target code + jmp to pbRemain
    BYTE cbCode;             // size of moved target code.
    BYTE cbCodeBreak;        // padding to make debugging easier.
    BYTE rbRestore[22];      // original target code.
    BYTE cbRestore;          // size of original target code.
    BYTE cbRestoreBreak;     // padding to make debugging easier.
    _DETOUR_ALIGN rAlign[8]; // instruction alignment array.
    PBYTE pbRemain;          // first instruction after moved code. [free list]
    PBYTE pbDetour;          // first instruction of detour function.
};

C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 72);

enum
{
    SIZE_OF_JMP = 5
};

inline PBYTE detour_gen_jmp_immediate(PBYTE pbCode, PBYTE pbJmpVal)
{
    PBYTE pbJmpSrc{ pbCode + 5 };
    *pbCode++ = 0xE9U; // jmp +imm32
    *(reinterpret_cast<INT32*&>(pbCode))++ = static_cast<INT32>((pbJmpVal - pbJmpSrc));
    return pbCode;
}

inline PBYTE detour_gen_jmp_indirect(PBYTE pbCode, PBYTE* ppbJmpVal)
{
    *pbCode++ = 0xffU; // jmp [+imm32]
    *pbCode++ = 0x25U;
    *(reinterpret_cast<INT32*&>(pbCode))++ = reinterpret_cast<INT32>((reinterpret_cast<PBYTE>(ppbJmpVal)));
    return pbCode;
}

inline PBYTE detour_gen_brk(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit)
    {
        *pbCode++ = 0xccU; // brk;
    }
    return pbCode;
}

inline PBYTE detour_skip_jmp(PBYTE pbCode, PVOID* ppGlobals)
{
    PBYTE pbCodeOriginal{};

    if (pbCode == nullptr)
    {
        return nullptr;
    }
    if (ppGlobals != nullptr)
    {
        *ppGlobals = nullptr;
    }

    // First, skip over the import vector if there is one.
    if ((pbCode[0] == 0xffU) && (pbCode[1] == 0x25U))
    { // jmp [imm32]
        // Looks like an import alias jump, then get the code it points to.
        PBYTE pbTarget{ *reinterpret_cast<UNALIGNED PBYTE*>(&pbCode[2]) };
        if (detour_is_imported(pbCode, pbTarget))
        {
            PBYTE pbNew{ *reinterpret_cast<UNALIGNED PBYTE*>(pbTarget) };
            DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
            pbCode = pbNew;
        }
    }

    // Then, skip over a patch jump
    if (pbCode[0] == 0xebU)
    { // jmp +imm8
        PBYTE pbNew{ pbCode + 2 + *reinterpret_cast<CHAR*>(&pbCode[1]) };
        DETOUR_TRACE(("%p->%p: skipped over short jump.\n", pbCode, pbNew));
        pbCode = pbNew;
        pbCodeOriginal = pbCode;

        // First, skip over the import vector if there is one.
        if ((pbCode[0] == 0xffU) && (pbCode[1] == 0x25U))
        { // jmp [imm32]
            // Looks like an import alias jump, then get the code it points to.
            PBYTE pbTarget{ *reinterpret_cast<UNALIGNED PBYTE*>(&pbCode[2]) };
            if (detour_is_imported(pbCode, pbTarget))
            {
                pbNew = *reinterpret_cast<UNALIGNED PBYTE*>(pbTarget);
                DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
                pbCode = pbNew;
            }
        }
        // Finally, skip over a long jump if it is the target of the patch jump.
        else if (pbCode[0] == 0xe9U)
        { // jmp +imm32
            pbNew = pbCode + 5 + *reinterpret_cast<UNALIGNED INT32*>(&pbCode[1]);
            DETOUR_TRACE(("%p->%p: skipped over long jump.\n", pbCode, pbNew));
            pbCode = pbNew;

            // Patches applied by the OS will jump through an HPAT page to get
            // the target function in the patch image. The jump is always performed
            // to the target function found at the current instruction pointer +
            // PAGE_SIZE - 6 (size of jump).
            // If this is an OS patch, we want to detour at the point of the target function
            // padding in the base image. Ideally, we would detour at the target function, but
            // since it's patched it begins with a short jump (to padding) which isn't long
            // enough to hold the detour code bytes.
            if ((pbCode[0] == 0xffU) &&
                (pbCode[1] == 0x25U) &&
                (*reinterpret_cast<UNALIGNED INT32*>(&pbCode[2]) == reinterpret_cast<UNALIGNED INT32>((pbCode + 0x1000U))))
            { // jmp [eip+PAGE_SIZE-6]

                DETOUR_TRACE(("%p->%p: OS patch encountered, reset back to long jump 5 bytes prior to target function.\n", pbCode, pbCodeOriginal));
                pbCode = pbCodeOriginal;
            }
        }
    }
    return pbCode;
}

inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE* ppLower,
                                   PDETOUR_TRAMPOLINE* ppUpper)
{
    // We have to place trampolines within +/- 2GB of code.
    ULONG_PTR lo{ detour_2gb_below(reinterpret_cast<ULONG_PTR>(pbCode)) };
    ULONG_PTR hi{ detour_2gb_above(reinterpret_cast<ULONG_PTR>(pbCode)) };
    DETOUR_TRACE(("[%p..%p..%p]\n", reinterpret_cast<PVOID>(lo), pbCode, reinterpret_cast<PVOID>(hi)));

    // And, within +/- 2GB of relative jmp targets.
    if (pbCode[0] == 0xe9U)
    { // jmp +imm32
        PBYTE pbNew{ pbCode + 5 + *reinterpret_cast<UNALIGNED INT32*>(&pbCode[1]) };

        if (pbNew < pbCode)
        {
            hi = detour_2gb_above(reinterpret_cast<ULONG_PTR>(pbNew));
        }
        else
        {
            lo = detour_2gb_below(reinterpret_cast<ULONG_PTR>(pbNew));
        }
        DETOUR_TRACE(("[%p..%p..%p] +imm32\n", reinterpret_cast<PVOID>(lo), pbCode, reinterpret_cast<PVOID>(hi)));
    }

    *ppLower = reinterpret_cast<PDETOUR_TRAMPOLINE>(lo);
    *ppUpper = reinterpret_cast<PDETOUR_TRAMPOLINE>(hi);
}

inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    if ((pbCode[0] == 0xebU) || // jmp +imm8
        (pbCode[0] == 0xe9U) || // jmp +imm32
        (pbCode[0] == 0xe0U) || // jmp eax
        (pbCode[0] == 0xc2U) || // ret +imm8
        (pbCode[0] == 0xc3U) || // ret
        (pbCode[0] == 0xccU))
    { // brk
        return TRUE;
    }
    else if ((pbCode[0] == 0xf3U) && (pbCode[1] == 0xc3U))
    { // rep ret
        return TRUE;
    }
    else if ((pbCode[0] == 0xffU) && (pbCode[1] == 0x25U))
    { // jmp [+imm32]
        return TRUE;
    }
    else if (((pbCode[0] == 0x26U) ||   // jmp es:
              (pbCode[0] == 0x2eU) ||   // jmp cs:
              (pbCode[0] == 0x36U) ||   // jmp ss:
              (pbCode[0] == 0x3eU) ||   // jmp ds:
              (pbCode[0] == 0x64U) ||   // jmp fs:
              (pbCode[0] == 0x65U)) && // jmp gs:
             (pbCode[1] == 0xffU) &&      // jmp [+imm32]
             (pbCode[2] == 0x25U))
        {
            return TRUE;
        }
    return FALSE;
}

inline ULONG detour_is_code_filler(PBYTE pbCode)
{
    // 1-byte through 11-byte NOPs.
    if (pbCode[0] == 0x90U)
    {
        return 1;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x90U))
    {
        return 2;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x00U))
    {
        return 3;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x40U) &&
        (pbCode[3] == 0x00U))
    {
        return 4;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x44U) &&
        (pbCode[3] == 0x00U) && (pbCode[4] == 0x00U))
    {
        return 5;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x0FU) && (pbCode[2] == 0x1FU) &&
        (pbCode[3] == 0x44U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U))
    {
        return 6;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x80U) &&
        (pbCode[3] == 0x00U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U))
    {
        return 7;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x84U) &&
        (pbCode[3] == 0x00U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U))
    {
        return 8;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x0FU) && (pbCode[2] == 0x1FU) &&
        (pbCode[3] == 0x84U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U) && (pbCode[8] == 0x00U))
    {
        return 9;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x66U) && (pbCode[2] == 0x0FU) &&
        (pbCode[3] == 0x1FU) && (pbCode[4] == 0x84U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U) && (pbCode[8] == 0x00U) &&
        (pbCode[9] == 0x00U))
    {
        return 10;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x66U) && (pbCode[2] == 0x66U) &&
        (pbCode[3] == 0x0FU) && (pbCode[4] == 0x1FU) && (pbCode[5] == 0x84U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U) && (pbCode[8] == 0x00U) &&
        (pbCode[9] == 0x00U) && (pbCode[10] == 0x00U))
    {
        return 11;
    }

    // int 3.
    if (pbCode[0] == 0xccU)
    {
        return 1;
    }
    return 0U;
}

#endif // DETOURS_X86

///////////////////////////////////////////////////////////////////////// X64.
//
#ifdef DETOURS_X64

struct _DETOUR_TRAMPOLINE
{
    // An X64 instruction can be 15 bytes long.
    // In practice 11 seems to be the limit.
#ifdef _M_ARM64EC
    // ARM64 instructions can expand up to six times when relocated.
    BYTE rbCode[128];       // target code + jmp to pbRemain.
    BYTE cbCode;            // size of moved target code.
    BYTE cbCodeBreak[3];    // padding to make debugging easier.
    BYTE rbRestore[30];     // original target code.
    BYTE cbRestore;         // size of original target code.
    BYTE cbRestoreBreak[3]; // padding to make debugging easier.
#else
    BYTE rbCode[30];     // target code + jmp to pbRemain.
    BYTE cbCode;         // size of moved target code.
    BYTE cbCodeBreak;    // padding to make debugging easier.
    BYTE rbRestore[30];  // original target code.
    BYTE cbRestore;      // size of original target code.
    BYTE cbRestoreBreak; // padding to make debugging easier.
#endif
    _DETOUR_ALIGN rAlign[8]; // instruction alignment array.
    PBYTE pbRemain;          // first instruction after moved code. [free list]
    PBYTE pbDetour;          // first instruction of detour function.
    BYTE rbCodeIn[8];        // jmp [pbDetour]
};

#ifdef _M_ARM64EC
C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 208);
#else
C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 96);
#endif

enum
{
    SIZE_OF_JMP = 5,
#ifdef _M_ARM64EC
    SIZE_OF_JMP_ARM64 = 12
#endif
};

inline PBYTE detour_gen_jmp_immediate(PBYTE pbCode, PBYTE pbJmpVal)
{
    PBYTE const pbJmpSrc{ pbCode + 5 };
    *pbCode++ = 0xE9U; // jmp +imm32
    *(reinterpret_cast<INT32*&>(pbCode))++ = static_cast<INT32>(pbJmpVal - pbJmpSrc);
    return pbCode;
}

inline PBYTE detour_gen_jmp_indirect(PBYTE pbCode, PBYTE* ppbJmpVal)
{
    PBYTE const pbJmpSrc{ pbCode + 6 };
    *pbCode++ = 0xffU; // jmp [+imm32]
    *pbCode++ = 0x25U;
    *(reinterpret_cast<INT32*&>(pbCode))++ = static_cast<INT32>(reinterpret_cast<PBYTE>(ppbJmpVal) - pbJmpSrc);
    return pbCode;
}

inline PBYTE detour_gen_brk(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit)
    {
        *pbCode++ = 0xccU; // brk;
    }
    return pbCode;
}

inline PBYTE detour_skip_jmp(PBYTE pbCode, PVOID* ppGlobals)
{
    PBYTE pbCodeOriginal{};

    if (pbCode == nullptr)
    {
        return nullptr;
    }
    if (ppGlobals != nullptr)
    {
        *ppGlobals = nullptr;
    }

    // First, skip over the import vector if there is one.
    if ((pbCode[0] == 0xffU) && (pbCode[1] == 0x25U))
    { // jmp [+imm32]
        // Looks like an import alias jump, then get the code it points to.
        PBYTE const pbTarget{ pbCode + 6 + *reinterpret_cast<UNALIGNED INT32*>(&pbCode[2]) };
        if (detour_is_imported(pbCode, pbTarget))
        {
            PBYTE const pbNew{ *reinterpret_cast<UNALIGNED PBYTE*>(pbTarget) };
            DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
            pbCode = pbNew;
        }
    }

    // Then, skip over a patch jump
    if (pbCode[0] == 0xebU)
    { // jmp +imm8
        PBYTE pbNew{ pbCode + 2 + *reinterpret_cast<CHAR*>(&pbCode[1]) };
        DETOUR_TRACE(("%p->%p: skipped over short jump.\n", pbCode, pbNew));
        pbCode = pbNew;
        pbCodeOriginal = pbCode;

        // First, skip over the import vector if there is one.
        if ((pbCode[0] == 0xffU) && (pbCode[1] == 0x25U))
        { // jmp [+imm32]
            // Looks like an import alias jump, then get the code it points to.
            PBYTE const pbTarget{ pbCode + 6 + *reinterpret_cast<UNALIGNED INT32*>(&pbCode[2]) };
            if (detour_is_imported(pbCode, pbTarget))
            {
                pbNew = *reinterpret_cast<UNALIGNED PBYTE*>(pbTarget);
                DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
                pbCode = pbNew;
            }
        }
        // Finally, skip over a long jump if it is the target of the patch jump.
        else if (pbCode[0] == 0xe9U)
        { // jmp +imm32
            pbNew = pbCode + 5 + *reinterpret_cast<UNALIGNED INT32*>(&pbCode[1]);
            DETOUR_TRACE(("%p->%p: skipped over long jump.\n", pbCode, pbNew));
            pbCode = pbNew;

            // Patches applied by the OS will jump through an HPAT page to get
            // the target function in the patch image. The jump is always performed
            // to the target function found at the current instruction pointer +
            // PAGE_SIZE - 6 (size of jump).
            // If this is an OS patch, we want to detour at the point of the target function
            // in the base image. Since we need 5 bytes to perform the jump, detour at the
            // point of the long jump instead of the short jump at the start of the target.
            if ((pbCode[0] == 0xffU) &&
                (pbCode[1] == 0x25U) &&
                (*reinterpret_cast<UNALIGNED INT32*>(&pbCode[2]) == 0xFFAU))
            { // jmp [rip+PAGE_SIZE-6]

                DETOUR_TRACE(("%p->%p: OS patch encountered, reset back to long jump 5 bytes prior to target function.\n", pbCode, pbCodeOriginal));
                pbCode = pbCodeOriginal;
            }
        }
    }
    return pbCode;
}

inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE* ppLower,
                                   PDETOUR_TRAMPOLINE* ppUpper)
{
    // We have to place trampolines within +/- 2GB of code.
    ULONG_PTR lo{ detour_2gb_below(reinterpret_cast<ULONG_PTR>(pbCode)) };
    ULONG_PTR hi{ detour_2gb_above(reinterpret_cast<ULONG_PTR>(pbCode)) };
    DETOUR_TRACE(("[%p..%p..%p]\n", reinterpret_cast<PVOID>(lo), pbCode, reinterpret_cast<PVOID>(hi)));

    // And, within +/- 2GB of relative jmp vectors.
    if ((pbCode[0] == 0xffU) && (pbCode[1] == 0x25U))
    { // jmp [+imm32]
        PBYTE const pbNew{ pbCode + 6 + *reinterpret_cast<UNALIGNED INT32*>(&pbCode[2]) };

        if (pbNew < pbCode)
        {
            hi = detour_2gb_above(reinterpret_cast<ULONG_PTR>(pbNew));
        }
        else
        {
            lo = detour_2gb_below(reinterpret_cast<ULONG_PTR>(pbNew));
        }
        DETOUR_TRACE(("[%p..%p..%p] [+imm32]\n", reinterpret_cast<PVOID>(lo), pbCode, reinterpret_cast<PVOID>(hi)));
    }
    // And, within +/- 2GB of relative jmp targets.
    else if (pbCode[0] == 0xe9U)
    { // jmp +imm32
        PBYTE const pbNew{ pbCode + 5 + *reinterpret_cast<UNALIGNED INT32*>(&pbCode[1]) };

        if (pbNew < pbCode)
        {
            hi = detour_2gb_above(reinterpret_cast<ULONG_PTR>(pbNew));
        }
        else
        {
            lo = detour_2gb_below(reinterpret_cast<ULONG_PTR>(pbNew));
        }
        DETOUR_TRACE(("[%p..%p..%p] +imm32\n", reinterpret_cast<PVOID>(lo), pbCode, reinterpret_cast<PVOID>(hi)));
    }

    *ppLower = reinterpret_cast<PDETOUR_TRAMPOLINE>(lo);
    *ppUpper = reinterpret_cast<PDETOUR_TRAMPOLINE>(hi);
}

inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    if ((pbCode[0] == 0xebU) || // jmp +imm8
        (pbCode[0] == 0xe9U) || // jmp +imm32
        (pbCode[0] == 0xe0U) || // jmp eax
        (pbCode[0] == 0xc2U) || // ret +imm8
        (pbCode[0] == 0xc3U) || // ret
        (pbCode[0] == 0xccU))
    { // brk
        return TRUE;
    }
    else if ((pbCode[0] == 0xf3U) && (pbCode[1] == 0xc3U))
    { // rep ret
        return TRUE;
    }
    else if ((pbCode[0] == 0xffU) && (pbCode[1] == 0x25U))
    { // jmp [+imm32]
        return TRUE;
    }
    else if (((pbCode[0] == 0x26U) ||   // jmp es:
              (pbCode[0] == 0x2eU) ||   // jmp cs:
              (pbCode[0] == 0x36U) ||   // jmp ss:
              (pbCode[0] == 0x3eU) ||   // jmp ds:
              (pbCode[0] == 0x64U) ||   // jmp fs:
              (pbCode[0] == 0x65U)) && // jmp gs:
             (pbCode[1] == 0xffU) &&      // jmp [+imm32]
             (pbCode[2] == 0x25U))
        {
            return TRUE;
        }
    return FALSE;
}

inline ULONG detour_is_code_filler(PBYTE pbCode)
{
    // 1-byte through 11-byte NOPs.
    if (pbCode[0] == 0x90U)
    {
        return 1;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x90U))
    {
        return 2;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x00U))
    {
        return 3;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x40U) &&
        (pbCode[3] == 0x00U))
    {
        return 4;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x44U) &&
        (pbCode[3] == 0x00U) && (pbCode[4] == 0x00U))
    {
        return 5;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x0FU) && (pbCode[2] == 0x1FU) &&
        (pbCode[3] == 0x44U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U))
    {
        return 6;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x80U) &&
        (pbCode[3] == 0x00U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U))
    {
        return 7;
    }
    if ((pbCode[0] == 0x0FU) && (pbCode[1] == 0x1FU) && (pbCode[2] == 0x84U) &&
        (pbCode[3] == 0x00U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U))
    {
        return 8;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x0FU) && (pbCode[2] == 0x1FU) &&
        (pbCode[3] == 0x84U) && (pbCode[4] == 0x00U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U) && (pbCode[8] == 0x00U))
    {
        return 9;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x66U) && (pbCode[2] == 0x0FU) &&
        (pbCode[3] == 0x1FU) && (pbCode[4] == 0x84U) && (pbCode[5] == 0x00U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U) && (pbCode[8] == 0x00U) &&
        (pbCode[9] == 0x00U))
    {
        return 10;
    }
    if ((pbCode[0] == 0x66U) && (pbCode[1] == 0x66U) && (pbCode[2] == 0x66U) &&
        (pbCode[3] == 0x0FU) && (pbCode[4] == 0x1FU) && (pbCode[5] == 0x84U) &&
        (pbCode[6] == 0x00U) && (pbCode[7] == 0x00U) && (pbCode[8] == 0x00U) &&
        (pbCode[9] == 0x00U) && (pbCode[10] == 0x00U))
    {
        return 11;
    }

    // int 3.
    if (pbCode[0] == 0xccU)
    {
        return 1;
    }
    return 0U;
}

#endif // DETOURS_X64

//////////////////////////////////////////////////////////////////////// IA64.
//
#ifdef DETOURS_IA64

struct _DETOUR_TRAMPOLINE
{
    // On the IA64, a trampoline is used for both incoming and outgoing calls.
    //
    // The trampoline contains the following bundles for the outgoing call:
    //      movl gp=target_gp;
    //      <relocated target bundle>
    //      brl  target_code;
    //
    // The trampoline contains the following bundles for the incoming call:
    //      alloc  r41=ar.pfs, b, 0, 8, 0
    //      mov    r40=rp
    //
    //      adds   r50=0, r39
    //      adds   r49=0, r38
    //      adds   r48=0, r37 ;;
    //
    //      adds   r47=0, r36
    //      adds   r46=0, r35
    //      adds   r45=0, r34
    //
    //      adds   r44=0, r33
    //      adds   r43=0, r32
    //      adds   r42=0, gp ;;
    //
    //      movl   gp=ffffffff`ffffffff ;;
    //
    //      brl.call.sptk.few rp=disas!TestCodes+20e0 (00000000`00404ea0) ;;
    //
    //      adds   gp=0, r42
    //      mov    rp=r40, +0 ;;
    //      mov.i  ar.pfs=r41
    //
    //      br.ret.sptk.many rp ;;
    //
    // This way, we only have to relocate a single bundle.
    //
    // The complicated incoming trampoline is required because we have to
    // create an additional stack frame so that we save and restore the gp.
    // We must do this because gp is a caller-saved register, but not saved
    // if the caller thinks the target is in the same DLL, which changes
    // when we insert a detour.
    //
    DETOUR_IA64_BUNDLE bMovlTargetGp;        // Bundle which sets target GP
    BYTE rbCode[sizeof(DETOUR_IA64_BUNDLE)]; // moved bundle.
    DETOUR_IA64_BUNDLE bBrlRemainEip;        // Brl to pbRemain
    // This must be adjacent to bBranchIslands.

    // Each instruction in the moved bundle could be a IP-relative chk or branch or call.
    // Any such instructions are changed to point to a brl in bBranchIslands.
    // This must be adjacent to bBrlRemainEip -- see "pbPool".
    DETOUR_IA64_BUNDLE bBranchIslands[DETOUR_IA64_INSTRUCTIONS_PER_BUNDLE];

    // Target of brl inserted in target function
    DETOUR_IA64_BUNDLE bAllocFrame;   // alloc frame
    DETOUR_IA64_BUNDLE bSave37to39;   // save r37, r38, r39.
    DETOUR_IA64_BUNDLE bSave34to36;   // save r34, r35, r36.
    DETOUR_IA64_BUNDLE bSaveGPto33;   // save gp, r32, r33.
    DETOUR_IA64_BUNDLE bMovlDetourGp; // set detour GP.
    DETOUR_IA64_BUNDLE bCallDetour;   // call detour.
    DETOUR_IA64_BUNDLE bPopFrameGp;   // pop frame and restore gp.
    DETOUR_IA64_BUNDLE bReturn;       // return to caller.

    PLABEL_DESCRIPTOR pldTrampoline{};

    BYTE rbRestore[sizeof(DETOUR_IA64_BUNDLE)]; // original target bundle.
    BYTE cbRestore;                             // size of original target code.
    BYTE cbCode;                                // size of moved target code.
    _DETOUR_ALIGN rAlign[14];                   // instruction alignment array.
    PBYTE pbRemain;                             // first instruction after moved code. [free list]
    PBYTE pbDetour;                             // first instruction of detour function.
    PPLABEL_DESCRIPTOR ppldDetour;              // [pbDetour,gpDetour]
    PPLABEL_DESCRIPTOR ppldTarget;              // [pbTarget,gpDetour]
};

C_ASSERT(sizeof(DETOUR_IA64_BUNDLE) == 16);
C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 256 + DETOUR_IA64_INSTRUCTIONS_PER_BUNDLE * 16);

enum
{
    SIZE_OF_JMP = sizeof(DETOUR_IA64_BUNDLE)
};

inline PBYTE detour_skip_jmp(PBYTE pPointer, PVOID* ppGlobals)
{
    PBYTE pGlobals{ nullptr };
    PBYTE pbCode{ nullptr };

    if (pPointer != nullptr)
    {
        PPLABEL_DESCRIPTOR ppld{ reinterpret_cast<PPLABEL_DESCRIPTOR>(pPointer) };
        pbCode = reinterpret_cast<PBYTE>(ppld->EntryPoint);
        pGlobals = reinterpret_cast<PBYTE>(ppld->GlobalPointer);
    }
    if (ppGlobals != nullptr)
    {
        *ppGlobals = pGlobals;
    }
    if (pbCode == nullptr)
    {
        return nullptr;
    }

    DETOUR_IA64_BUNDLE* pb{ reinterpret_cast<DETOUR_IA64_BUNDLE*>(pbCode) };

    // IA64 Local Import Jumps look like:
    //      addl   r2=ffffffff`ffe021c0, gp ;;
    //      ld8    r2=[r2]
    //      nop.i  0 ;;
    //
    //      ld8    r3=[r2], 8 ;;
    //      ld8    gp=[r2]
    //      mov    b6=r3, +0
    //
    //      nop.m  0
    //      nop.i  0
    //      br.cond.sptk.few b6
    //

    //                     002024000200100b
    if (((pb[0].wide[0] & 0xfffffc000603ffffULL) == 0x002024000200100bULL) &&
        (pb[0].wide[1] == 0x0004000000203008ULL) &&
        (pb[1].wide[0] == 0x001014180420180aULL) &&
        (pb[1].wide[1] == 0x07000830c0203008ULL) &&
        (pb[2].wide[0] == 0x0000000100000010ULL) &&
        (pb[2].wide[1] == 0x0080006000000200ULL))
    {

        ULONG64 offset{
            ((pb[0].wide[0] & 0x0000000001fc0000U) >> 18) | // imm7b
            ((pb[0].wide[0] & 0x000001ff00000000ULL) >> 25) | // imm9d
            ((pb[0].wide[0] & 0x00000000f8000000U) >> 11) };  // imm5c
        if (pb[0].wide[0] & 0x0000020000000000ULL)
        { // sign
            offset |= 0xffffffffffe00000ULL;
        }
        PBYTE pbTarget{ pGlobals + offset };
        DETOUR_TRACE(("%p: potential import jump, target=%p\n", pb, pbTarget));

        if ((detour_is_imported(pbCode, pbTarget)) && (*reinterpret_cast<PBYTE*>(pbTarget) != nullptr))
        {
            DETOUR_TRACE(("%p: is import jump, label=%p\n", pb, *reinterpret_cast<PBYTE*>(pbTarget)));

            PPLABEL_DESCRIPTOR ppld{ reinterpret_cast<PPLABEL_DESCRIPTOR>(*reinterpret_cast<PBYTE*>(pbTarget)) };
            pbCode = reinterpret_cast<PBYTE>(ppld->EntryPoint);
            pGlobals = reinterpret_cast<PBYTE>(ppld->GlobalPointer);
            if (ppGlobals != nullptr)
            {
                *ppGlobals = pGlobals;
            }
        }
    }
    return pbCode;
}


inline void detour_find_jmp_bounds([[maybe_unused]] PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE* ppLower,
                                   PDETOUR_TRAMPOLINE* ppUpper)
{
    *ppLower = reinterpret_cast<PDETOUR_TRAMPOLINE>(static_cast<ULONG_PTR>(0x0000000000080000U));
    *ppUpper = reinterpret_cast<PDETOUR_TRAMPOLINE>(static_cast<ULONG_PTR>(0xfffffffffff80000ULL));
}

inline BOOL detour_does_code_end_function([[maybe_unused]] PBYTE pbCode)
{
    // Routine not needed on IA64.
    return FALSE;
}

inline ULONG detour_is_code_filler([[maybe_unused]] PBYTE pbCode)
{
    // Routine not needed on IA64.
    return 0U;
}

#endif // DETOURS_IA64

#ifdef DETOURS_ARM

struct _DETOUR_TRAMPOLINE
{
    // A Thumb-2 instruction can be 2 or 4 bytes long.
    BYTE rbCode[62];         // target code + jmp to pbRemain
    BYTE cbCode;             // size of moved target code.
    BYTE cbCodeBreak;        // padding to make debugging easier.
    BYTE rbRestore[22];      // original target code.
    BYTE cbRestore;          // size of original target code.
    BYTE cbRestoreBreak;     // padding to make debugging easier.
    _DETOUR_ALIGN rAlign[8]; // instruction alignment array.
    PBYTE pbRemain;          // first instruction after moved code. [free list]
    PBYTE pbDetour;          // first instruction of detour function.
};

C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 104);

enum
{
    SIZE_OF_JMP = 8
};

inline PBYTE align4(PBYTE pValue)
{
    return reinterpret_cast<PBYTE>((reinterpret_cast<ULONG>(pValue)) & ~static_cast<ULONG>(3U));
}

inline ULONG fetch_thumb_opcode(PBYTE pbCode)
{
    ULONG Opcode{ *reinterpret_cast<UINT16*>(&pbCode[0]) };
    if (Opcode >= 0xe800U)
    {
        Opcode = (Opcode << 16) | *reinterpret_cast<UINT16*>(&pbCode[2]);
    }
    return Opcode;
}

inline void write_thumb_opcode(PBYTE& pbCode, ULONG Opcode)
{
    if (Opcode >= 0x10000U)
    {
        *(reinterpret_cast<UINT16*&>(pbCode))++ = Opcode >> 16;
    }
    *(reinterpret_cast<UINT16*&>(pbCode))++ = static_cast<UINT16>(Opcode);
}

PBYTE detour_gen_jmp_immediate(PBYTE pbCode, PBYTE* ppPool, PBYTE pbJmpVal)
{
    PBYTE pbLiteral{};
    if (ppPool != nullptr)
    {
        *ppPool = *ppPool - 4;
        pbLiteral = *ppPool;
    }
    else
    {
        pbLiteral = align4(pbCode + 6);
    }

    *(reinterpret_cast<PBYTE*&>(pbLiteral)) = DETOURS_PBYTE_TO_PFUNC(pbJmpVal);
    LONG delta{ pbLiteral - align4(pbCode + 4) };

    write_thumb_opcode(pbCode, 0xf8dff000U | delta); // LDR PC,[PC+n]

    if (ppPool == nullptr)
    {
        if ((reinterpret_cast<ULONG>(pbCode) & 2U) != 0U)
        {
            write_thumb_opcode(pbCode, 0xdefeU); // BREAK
        }
        pbCode += 4;
    }
    return pbCode;
}

inline PBYTE detour_gen_brk(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit)
    {
        write_thumb_opcode(pbCode, 0xdefeU);
    }
    return pbCode;
}

inline PBYTE detour_skip_jmp(PBYTE pbCode, PVOID* ppGlobals)
{
    if (pbCode == nullptr)
    {
        return nullptr;
    }
    if (ppGlobals != nullptr)
    {
        *ppGlobals = nullptr;
    }

    // Skip over the import jump if there is one.
    pbCode = reinterpret_cast<PBYTE>(DETOURS_PFUNC_TO_PBYTE(pbCode));
    ULONG Opcode{ fetch_thumb_opcode(pbCode) };

    if ((Opcode & 0xfbf08f00U) == 0xf2400c00U)
    { // movw r12,#xxxx
        ULONG Opcode2{ fetch_thumb_opcode(pbCode + 4) };

        if ((Opcode2 & 0xfbf08f00U) == 0xf2c00c00U)
        { // movt r12,#xxxx
            ULONG Opcode3{ fetch_thumb_opcode(pbCode + 8) };
            if (Opcode3 == 0xf8dcf000U)
            { // ldr  pc,[r12]
                PBYTE pbTarget{ reinterpret_cast<PBYTE>(((Opcode2 << 12) & 0xf7000000U) |
                                                         ((Opcode2 << 1) & 0x08000000U) |
                                                         ((Opcode2 << 16) & 0x00ff0000U) |
                                                         ((Opcode >> 4) & 0x0000f700U) |
                                                         ((Opcode >> 15) & 0x00000800U) |
                                                         ((Opcode >> 0) & 0x000000ffU)) };
                if (detour_is_imported(pbCode, pbTarget))
                {
                    PBYTE pbNew{ *reinterpret_cast<PBYTE*>(pbTarget) };
                    pbNew = DETOURS_PFUNC_TO_PBYTE(pbNew);
                    DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
                    return pbNew;
                }
            }
        }
    }
    return pbCode;
}

inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE* ppLower,
                                   PDETOUR_TRAMPOLINE* ppUpper)
{
    // We have to place trampolines within +/- 2GB of code.
    ULONG_PTR lo{ detour_2gb_below(reinterpret_cast<ULONG_PTR>(pbCode)) };
    ULONG_PTR hi{ detour_2gb_above(reinterpret_cast<ULONG_PTR>(pbCode)) };
    DETOUR_TRACE(("[%p..%p..%p]\n", reinterpret_cast<PVOID>(lo), pbCode, reinterpret_cast<PVOID>(hi)));

    *ppLower = reinterpret_cast<PDETOUR_TRAMPOLINE>(lo);
    *ppUpper = reinterpret_cast<PDETOUR_TRAMPOLINE>(hi);
}


inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    ULONG Opcode{ fetch_thumb_opcode(pbCode) };
    if (((Opcode & 0xffffff87U) == 0x4700U) || // bx <reg>
        ((Opcode & 0xf800d000U) == 0xf0009000U))
    { // b <imm20>
        return TRUE;
    }
    if ((Opcode & 0xffff8000U) == 0xe8bd8000U)
    { // pop {...,pc}
        __debugbreak();
        return TRUE;
    }
    if ((Opcode & 0xffffff00U) == 0x0000bd00U)
    { // pop {...,pc}
        __debugbreak();
        return TRUE;
    }
    return FALSE;
}

inline ULONG detour_is_code_filler(PBYTE pbCode)
{
    if ((pbCode[0] == 0x00U) && (pbCode[1] == 0xbfU))
    { // nop.
        return 2;
    }
    if ((pbCode[0] == 0x00U) && (pbCode[1] == 0x00U))
    { // zero-filled padding.
        return 2;
    }
    return 0U;
}

#endif // DETOURS_ARM

#ifdef DETOURS_ARM64

struct _DETOUR_TRAMPOLINE
{
    // An ARM64 instruction is 4 bytes long.
    //
    // The overwrite is always composed of 3 instructions (12 bytes) which perform an indirect jump
    // using _DETOUR_TRAMPOLINE::pbDetour as the address holding the target location.
    //
    // Copied instructions can expand.
    //
    // The scheme using MovImmediate can cause an instruction
    // to grow as much as 6 times.
    // That would be Bcc or Tbz with a large address space:
    //   4 instructions to form immediate
    //   inverted tbz/bcc
    //   br
    //
    // An expansion of 4 is not uncommon -- bl/blr and small address space:
    //   3 instructions to form immediate
    //   br or brl
    //
    // A theoretical maximum for rbCode is therefore 4*4*6 + 16 = 112 (another 16 for jmp to pbRemain).
    //
    // With literals, the maximum expansion is 5, including the literals: 4*4*5 + 16 = 96.
    //
    // The number is rounded up to 128. m_rbScratchDst should match this.
    //
    BYTE rbCode[128];        // target code + jmp to pbRemain
    BYTE cbCode;             // size of moved target code.
    BYTE cbCodeBreak[3];     // padding to make debugging easier.
    BYTE rbRestore[24];      // original target code.
    BYTE cbRestore;          // size of original target code.
    BYTE cbRestoreBreak[3];  // padding to make debugging easier.
    _DETOUR_ALIGN rAlign[8]; // instruction alignment array.
    PBYTE pbRemain;          // first instruction after moved code. [free list]
    PBYTE pbDetour;          // first instruction of detour function.
};

C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 192);

enum
{
    SIZE_OF_JMP = 12
};

#endif // DETOURS_ARM64

#if defined(DETOURS_ARM64) || defined(_M_ARM64EC)

inline ULONG fetch_opcode(PBYTE pbCode)
{
    return *reinterpret_cast<ULONG*>(pbCode);
}

inline void write_opcode(PBYTE& pbCode, ULONG Opcode)
{
    *reinterpret_cast<ULONG*>(pbCode) = Opcode;
    pbCode += 4;
}

struct ARM64_INDIRECT_JMP
{
    struct
    {
        ULONG Rd : 5;
        ULONG immhi : 19;
        ULONG iop : 5;
        ULONG immlo : 2;
        ULONG op : 1;
    } ardp;

    struct
    {
        ULONG Rt : 5;
        ULONG Rn : 5;
        ULONG imm : 12;
        ULONG opc : 2;
        ULONG iop1 : 2;
        ULONG V : 1;
        ULONG iop2 : 3;
        ULONG size : 2;
    } ldr;

    ULONG br{};
};

#pragma warning(push)
#pragma warning(disable : 4201)

union ARM64_INDIRECT_IMM
{
    struct
    {
        ULONG64 pad : 12;
        ULONG64 adrp_immlo : 2;
        ULONG64 adrp_immhi : 19;
    };

    LONG64 value{};
};

#pragma warning(pop)

PBYTE detour_gen_jmp_indirect_arm64(BYTE* pbCode, ULONG64* pbJmpVal)
{
    // adrp x17, [jmpval]
    // ldr x17, [x17, jmpval]
    // br x17

    struct ARM64_INDIRECT_JMP* pIndJmp;
    union ARM64_INDIRECT_IMM jmpIndAddr;

    jmpIndAddr.value = ((reinterpret_cast<LONG64>(pbJmpVal)) & 0xFFFFFFFFFFFFF000ULL) -
                       ((reinterpret_cast<LONG64>(pbCode)) & 0xFFFFFFFFFFFFF000ULL);

    pIndJmp = reinterpret_cast<ARM64_INDIRECT_JMP*>(pbCode);
    pbCode = reinterpret_cast<BYTE*>(pIndJmp + 1);

    pIndJmp->ardp.Rd = 17;
    pIndJmp->ardp.immhi = jmpIndAddr.adrp_immhi;
    pIndJmp->ardp.iop = 0x10U;
    pIndJmp->ardp.immlo = jmpIndAddr.adrp_immlo;
    pIndJmp->ardp.op = 1;

    pIndJmp->ldr.Rt = 17;
    pIndJmp->ldr.Rn = 17;
    pIndJmp->ldr.imm = ((reinterpret_cast<ULONG64>(pbJmpVal)) & 0xFFFU) / 8;
    pIndJmp->ldr.opc = 1;
    pIndJmp->ldr.iop1 = 1;
    pIndJmp->ldr.V = 0U;
    pIndJmp->ldr.iop2 = 7;
    pIndJmp->ldr.size = 3;

    pIndJmp->br = 0xD61F0220U;

    return pbCode;
}

PBYTE detour_gen_jmp_immediate_arm64(PBYTE pbCode, PBYTE* ppPool, PBYTE pbJmpVal)
{
    PBYTE pbLiteral{};
    if (ppPool != nullptr)
    {
        *ppPool = *ppPool - 8;
        pbLiteral = *ppPool;
    }
    else
    {
        pbLiteral = pbCode + 8;
    }

    *(reinterpret_cast<PBYTE*&>(pbLiteral)) = pbJmpVal;
    LONG delta{ static_cast<LONG>(pbLiteral - pbCode) };

    write_opcode(pbCode, 0x58000011U | ((delta / 4) << 5)); // LDR X17,[PC+n]
    write_opcode(pbCode, 0xd61f0000U | (17 << 5));          // BR X17

    if (ppPool == nullptr)
    {
        pbCode += 8;
    }
    return pbCode;
}

inline PBYTE detour_gen_brk_arm64(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit)
    {
        write_opcode(pbCode, 0xd4100000U | (0xf000U << 5));
    }
    return pbCode;
}

inline INT64 detour_sign_extend(UINT64 value, UINT bits)
{
    const UINT left{ 64 - bits };
    const INT64 m1{ -1 };
    const INT64 wide{ static_cast<INT64>(value << left) };
    const INT64 sign{ (wide < 0) ? (m1 << bits) : 0 };
    return value | sign;
}

inline PBYTE detour_skip_jmp_arm64(PBYTE pbCode, PVOID* ppGlobals)
{
    if (pbCode == nullptr)
    {
        return nullptr;
    }
    if (ppGlobals != nullptr)
    {
        *ppGlobals = nullptr;
    }

    // Skip over the import jump if there is one.
    pbCode = reinterpret_cast<PBYTE>(pbCode);
    ULONG Opcode{ fetch_opcode(pbCode) };

    if ((Opcode & 0x9f00001fU) == 0x90000010U)
    { // adrp  x16, IAT
        ULONG Opcode2{ fetch_opcode(pbCode + 4) };

        if ((Opcode2 & 0xffe003ffU) == 0xf9400210U)
        { // ldr   x16, [x16, IAT]
            ULONG Opcode3{ fetch_opcode(pbCode + 8) };

            if (Opcode3 == 0xd61f0200U)
            { // br    x16

                /* https: //static.docs.arm.com/ddi0487/bb/DDI0487B_b_armv8_arm.pdf
                    The ADRP instruction shifts a signed, 21-bit immediate left by 12 bits, adds it to the value of the program counter with
                    the bottom 12 bits cleared to zero, and then writes the result to a general-purpose register. This permits the
                    calculation of the address at a 4KB aligned memory region. In conjunction with an ADD (immediate) instruction, or
                    a Load/Store instruction with a 12-bit immediate offset, this allows for the calculation of, or access to, any address
                    within +/- 4GB of the current PC.

                PC-rel. addressing
                    This section describes the encoding of the PC-rel. addressing instruction class. The encodings in this section are
                    decoded from Data Processing -- Immediate on page C4-226.
                    Add/subtract (immediate)
                    This section describes the encoding of the Add/subtract (immediate) instruction class. The encodings in this section
                    are decoded from Data Processing -- Immediate on page C4-226.
                    Decode fields
                    Instruction page
                    op
                    0 ADR
                    1 ADRP

                C6.2.10 ADRP
                    Form PC-relative address to 4KB page adds an immediate value that is shifted left by 12 bits, to the PC value to
                    form a PC-relative address, with the bottom 12 bits masked out, and writes the result to the destination register.
                    ADRP <Xd>, <label>
                    imm = SignExtend(immhi:immlo:Zeros(12), 64);

                    31  30 29 28 27 26 25 24 23 5    4 0
                    1   immlo  1  0  0  0  0  immhi  Rd
                         9             0

                Rd is hardcoded as 0x10U above.
                Immediate is 21 signed bits split into 2 bits and 19 bits, and is scaled by 4K.
                */
                const UINT64 pageLow2{ (Opcode >> 29) & 3 };
                const UINT64 pageHigh19{ (Opcode >> 5) & ~(~0ui64 << 19) };
                const INT64 page{ detour_sign_extend((pageHigh19 << 2) | pageLow2, 21) << 12 };

                /* https: //static.docs.arm.com/ddi0487/bb/DDI0487B_b_armv8_arm.pdf

                    C6.2.101 LDR (immediate)
                    Load Register (immediate) loads a word or doubleword from memory and writes it to a register. The address that is
                    used for the load is calculated from a base register and an immediate offset.
                    The Unsigned offset variant scales the immediate offset value by the size of the value accessed before adding it
                    to the base register value.

                Unsigned offset
                64-bit variant Applies when size == 11.
                    31 30 29 28  27 26 25 24  23 22  21   10   9 5   4 0
                     1  x  1  1   1  0  0  1   0  1  imm12      Rn    Rt
                         F             9        4              200    10

                That is, two low 5 bit fields are registers, hardcoded as 0x10U and 0x10U << 5 above,
                then unsigned size-unscaled (8) 12-bit offset, then opcode bits 0xF94U.
                */
                const UINT64 offset{ ((Opcode2 >> 10) & ~(~0ui64 << 12)) << 3 };

                const PBYTE pbTarget{ reinterpret_cast<PBYTE>(reinterpret_cast<ULONG64>(pbCode) & 0xfffffffffffff000ULL) + page + offset };

                if (detour_is_imported(pbCode, pbTarget))
                {
                    PBYTE pbNew{ *reinterpret_cast<PBYTE*>(pbTarget) };
                    DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
                    return pbNew;
                }
            }
        }
    }
    return pbCode;
}

inline void detour_find_jmp_bounds_arm64(PBYTE pbCode, PDETOUR_TRAMPOLINE* ppLower, PDETOUR_TRAMPOLINE* ppUpper)
{
    // The encoding used by detour_gen_jmp_indirect_arm64 actually enables a
    // displacement of +/- 4GiB. In the future, this could be changed to
    // reflect that. For now, just reuse the x86 logic which is plenty.

    ULONG_PTR lo{ detour_2gb_below(reinterpret_cast<ULONG_PTR>(pbCode)) };
    ULONG_PTR hi{ detour_2gb_above(reinterpret_cast<ULONG_PTR>(pbCode)) };
    DETOUR_TRACE(("[%p..%p..%p]\n", reinterpret_cast<PVOID>(lo), pbCode, reinterpret_cast<PVOID>(hi)));

    *ppLower = reinterpret_cast<PDETOUR_TRAMPOLINE>(lo);
    *ppUpper = reinterpret_cast<PDETOUR_TRAMPOLINE>(hi);
}

inline BOOL detour_is_code_os_patched(PBYTE pbCode)
{
    // Identify whether the provided code pointer is a OS patch jump.
    // We can do this by checking if a branch (b <imm26>) is present, and if so,
    // it must be jumping to an HPAT page containing ldr <reg> [PC+PAGE_SIZE-4], br <reg>.
    ULONG Opcode{ fetch_opcode(pbCode) };

    if ((Opcode & 0xfc000000U) != 0x14000000U)
    {
        return FALSE;
    }
    // The branch must be jumping forward if it's going into the HPAT.
    // Check that the sign bit is cleared.
    if ((Opcode & 0x2000000U) != 0U)
    {
        return FALSE;
    }
    ULONG Delta{ static_cast<ULONG>((Opcode & 0x1FFFFFFU) * 4) };
    PBYTE BranchTarget{ pbCode + Delta };

    // Now inspect the opcodes of the code we jumped to in order to determine if it's HPAT.
    ULONG HpatOpcode1{ fetch_opcode(BranchTarget) };
    ULONG HpatOpcode2{ fetch_opcode(BranchTarget + 4) };

    if (HpatOpcode1 != 0x58008010U)
    { // ldr <reg> [PC+PAGE_SIZE]
        return FALSE;
    }
    if (HpatOpcode2 != 0xd61f0200U)
    { // br <reg>
        return FALSE;
    }
    return TRUE;
}

inline BOOL detour_does_code_end_function_arm64(PBYTE pbCode)
{
    ULONG Opcode{ fetch_opcode(pbCode) };
    // When the OS has patched a function entry point, it will incorrectly
    // appear as though the function is just a single branch instruction.
    if (detour_is_code_os_patched(pbCode))
    {
        return FALSE;
    }
    if (((Opcode & 0xffbffc1fU) == 0xd61f0000U) || // ret/br <reg>
        ((Opcode & 0xfc000000U) == 0x14000000U))
    { // b <imm26>
        return TRUE;
    }
    return FALSE;
}

inline ULONG detour_is_code_filler_arm64(PBYTE pbCode)
{
    if (*reinterpret_cast<ULONG*>(pbCode) == 0xd503201fU)
    { // nop.
        return 4;
    }
    if (*reinterpret_cast<ULONG*>(pbCode) == 0x00000000U)
    { // zero-filled padding.
        return 4;
    }
    return 0U;
}

#ifdef _M_ARM64EC
inline PBYTE detour_skip_jmp_arm64ec(PBYTE pbCode, PVOID* ppGlobals, BOOL* pfArm64Ec)
{
    if (pbCode == nullptr)
    {
        if (ppGlobals != nullptr)
        {
            *ppGlobals = nullptr;
        }
        if (pfArm64Ec != nullptr)
        {
            *pfArm64Ec = FALSE;
        }
        return nullptr;
    }

    pbCode = detour_is_ec_code(pbCode)
                 ? detour_skip_jmp_arm64(pbCode, ppGlobals)
                 : detour_skip_jmp(pbCode, ppGlobals);

    if (pfArm64Ec != nullptr)
    {
        *pfArm64Ec = detour_is_ec_code(pbCode);
    }
    return pbCode;
}
#endif // _M_ARM64EC

#endif // defined(DETOURS_ARM64) || defined(_M_ARM64EC)

//////////////////////////////////////////////// Trampoline Memory Management.
//
struct DETOUR_REGION
{
    ULONG dwSignature{};
    DETOUR_REGION* pNext;     // Next region in list of regions.
    DETOUR_TRAMPOLINE* pFree; // List of free trampolines in this region.
#ifdef _M_ARM64EC
    BOOL fEcCode{};
#endif
};
using PDETOUR_REGION = DETOUR_REGION*;

const ULONG DETOUR_REGION_SIGNATURE{ 'Rrtd' };
const ULONG DETOUR_REGION_SIZE{ 0x10000U };
const ULONG DETOUR_TRAMPOLINES_PER_REGION{ (DETOUR_REGION_SIZE / sizeof(DETOUR_TRAMPOLINE)) - 1U };
static PDETOUR_REGION s_pRegions{ nullptr }; // List of all regions.
static PDETOUR_REGION s_pRegion{ nullptr };  // Default region.

[[nodiscard]] static DWORD detour_writable_trampoline_regions()
{
    // Mark all of the regions as writable.
    for (PDETOUR_REGION pRegion{ s_pRegions }; pRegion != nullptr; pRegion = pRegion->pNext)
    {
        DWORD dwOld{};
        if (!VirtualProtect(pRegion, DETOUR_REGION_SIZE, PAGE_EXECUTE_READWRITE, &dwOld))
        {
            return GetLastError();
        }
    }
    return NO_ERROR;
}

static void detour_runnable_trampoline_regions()
{
    HANDLE const hProcess{ GetCurrentProcess() };

    // Mark all of the regions as executable.
    for (PDETOUR_REGION pRegion{ s_pRegions }; pRegion != nullptr; pRegion = pRegion->pNext)
    {
        DWORD dwOld{};
        VirtualProtect(pRegion, DETOUR_REGION_SIZE, PAGE_EXECUTE_READ, &dwOld);
        FlushInstructionCache(hProcess, pRegion, DETOUR_REGION_SIZE);
    }
}

[[nodiscard]] static PBYTE detour_alloc_round_down_to_region(PBYTE pbTry)
{
    // WinXP64 returns free areas that aren't REGION aligned to 32-bit applications.
    const ULONG_PTR extra{ (reinterpret_cast<ULONG_PTR>(pbTry)) & (DETOUR_REGION_SIZE - 1) };
    if (extra != 0U)
    {
        pbTry -= extra;
    }
    return pbTry;
}

[[nodiscard]] static PBYTE detour_alloc_round_up_to_region(PBYTE pbTry)
{
    // WinXP64 returns free areas that aren't REGION aligned to 32-bit applications.
    const ULONG_PTR extra{ (reinterpret_cast<ULONG_PTR>(pbTry)) & (DETOUR_REGION_SIZE - 1) };
    if (extra != 0U)
    {
        const ULONG_PTR adjust{ DETOUR_REGION_SIZE - extra };
        pbTry += adjust;
    }
    return pbTry;
}

// Starting at pbLo, try to allocate a memory region, continue until pbHi.

[[nodiscard]] static PVOID detour_alloc_region(PBYTE pbTry, [[maybe_unused]] BOOL fEcCode)
{
#ifdef _M_ARM64EC
    if (fEcCode)
    {
        using PF_VIRTUAL_ALLOC2 = PVOID(WINAPI*)(HANDLE Process,
                                                 PVOID BaseAddress,
                                                 SIZE_T Size,
                                                 ULONG AllocationType,
                                                 ULONG PageProtection,
                                                 MEM_EXTENDED_PARAMETER * ExtendedParameters,
                                                 ULONG ParameterCount);

        HMODULE hKernelBase{ GetModuleHandleW(L"kernelbase.dll") };
        PF_VIRTUAL_ALLOC2 pfnVirtualAlloc2{ hKernelBase != nullptr
                                                 ? reinterpret_cast<PF_VIRTUAL_ALLOC2>(GetProcAddress(hKernelBase, "VirtualAlloc2"))
                                                 : nullptr };
        if (pfnVirtualAlloc2 == nullptr)
        {
            SetLastError(ERROR_NOT_SUPPORTED);
            return nullptr;
        }

        MEM_EXTENDED_PARAMETER parameter{};
        parameter.Type = MemExtendedParameterAttributeFlags;
        parameter.ULong64 = MEM_EXTENDED_PARAMETER_EC_CODE;
        return pfnVirtualAlloc2(GetCurrentProcess(),
                                pbTry,
                                DETOUR_REGION_SIZE,
                                MEM_COMMIT | MEM_RESERVE,
                                PAGE_EXECUTE_READWRITE,
                                &parameter,
                                1);
    }
#else
#endif

    return VirtualAlloc(pbTry,
                        DETOUR_REGION_SIZE,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE);
}

[[nodiscard]] static PVOID detour_alloc_region_from_lo(PBYTE pbLo, PBYTE pbHi, BOOL fEcCode)
{
    PBYTE pbTry{ detour_alloc_round_up_to_region(pbLo) };

    DETOUR_TRACE((" Looking for free region in %p..%p from %p:\n", pbLo, pbHi, pbTry));

    for (; pbTry < pbHi;)
    {
        MEMORY_BASIC_INFORMATION mbi{};

        if ((pbTry >= s_pSystemRegionLowerBound) && (pbTry <= s_pSystemRegionUpperBound))
        {
            // Skip region reserved for system DLLs, but preserve address space entropy.
            pbTry += 0x08000000U;
            continue;
        }

        ZeroMemory(&mbi, sizeof(mbi));
        if (!VirtualQuery(pbTry, &mbi, sizeof(mbi)))
        {
            break;
        }

        DETOUR_TRACE(("  Try %p => %p..%p %6lx\n",
                      pbTry,
                      mbi.BaseAddress,
                      reinterpret_cast<PBYTE>(mbi.BaseAddress) + mbi.RegionSize - 1,
                      mbi.State));

        if ((mbi.State == MEM_FREE) && (mbi.RegionSize >= DETOUR_REGION_SIZE))
        {

            PVOID const pv{ detour_alloc_region(pbTry, fEcCode) };
            if (pv != nullptr)
            {
                return pv;
            }
            else if (GetLastError() == ERROR_DYNAMIC_CODE_BLOCKED)
            {
                return nullptr;
            }
            pbTry += DETOUR_REGION_SIZE;
        }
        else
        {
            pbTry = detour_alloc_round_up_to_region(static_cast<PBYTE>(mbi.BaseAddress) + mbi.RegionSize);
        }
    }
    return nullptr;
}

// Starting at pbHi, try to allocate a memory region, continue until pbLo.

[[nodiscard]] static PVOID detour_alloc_region_from_hi(PBYTE pbLo, PBYTE pbHi, BOOL fEcCode)
{
    PBYTE pbTry{ detour_alloc_round_down_to_region(pbHi - DETOUR_REGION_SIZE) };

    DETOUR_TRACE((" Looking for free region in %p..%p from %p:\n", pbLo, pbHi, pbTry));

    for (; pbTry > pbLo;)
    {
        MEMORY_BASIC_INFORMATION mbi{};

        DETOUR_TRACE(("  Try %p\n", pbTry));
        if ((pbTry >= s_pSystemRegionLowerBound) && (pbTry <= s_pSystemRegionUpperBound))
        {
            // Skip region reserved for system DLLs, but preserve address space entropy.
            pbTry -= 0x08000000U;
            continue;
        }

        ZeroMemory(&mbi, sizeof(mbi));
        if (!VirtualQuery(pbTry, &mbi, sizeof(mbi)))
        {
            break;
        }

        DETOUR_TRACE(("  Try %p => %p..%p %6lx\n",
                      pbTry,
                      mbi.BaseAddress,
                      reinterpret_cast<PBYTE>(mbi.BaseAddress) + mbi.RegionSize - 1,
                      mbi.State));

        if ((mbi.State == MEM_FREE) && (mbi.RegionSize >= DETOUR_REGION_SIZE))
        {

            PVOID const pv{ detour_alloc_region(pbTry, fEcCode) };
            if (pv != nullptr)
            {
                return pv;
            }
            else if (GetLastError() == ERROR_DYNAMIC_CODE_BLOCKED)
            {
                return nullptr;
            }
            pbTry -= DETOUR_REGION_SIZE;
        }
        else
        {
            pbTry = detour_alloc_round_down_to_region(static_cast<PBYTE>(mbi.AllocationBase) - DETOUR_REGION_SIZE);
        }
    }
    return nullptr;
}

[[nodiscard]] static PVOID detour_alloc_trampoline_allocate_new(PBYTE pbTarget,
                                                  PDETOUR_TRAMPOLINE pLo,
                                                  PDETOUR_TRAMPOLINE pHi,
                                                  BOOL fEcCode)
{
    PVOID pbTry{ nullptr };

    // NB: We must always also start the search at an offset from pbTarget
    //     in order to maintain ASLR entropy.

#if defined(DETOURS_64BIT)
    // Try looking 1GB below or lower.
    if ((pbTry == nullptr) && (pbTarget > reinterpret_cast<PBYTE>(0x40000000U)))
    {
        pbTry = detour_alloc_region_from_hi(reinterpret_cast<PBYTE>(pLo), pbTarget - 0x40000000U, fEcCode);
    }
    // Try looking 1GB above or higher.
    if ((pbTry == nullptr) && (pbTarget < reinterpret_cast<PBYTE>(0xffffffff40000000ULL)))
    {
        pbTry = detour_alloc_region_from_lo(pbTarget + 0x40000000U, reinterpret_cast<PBYTE>(pHi), fEcCode);
    }
    // Try looking 1GB below or higher.
    if ((pbTry == nullptr) && (pbTarget > reinterpret_cast<PBYTE>(0x40000000U)))
    {
        pbTry = detour_alloc_region_from_lo(pbTarget - 0x40000000U, pbTarget, fEcCode);
    }
    // Try looking 1GB above or lower.
    if ((pbTry == nullptr) && (pbTarget < reinterpret_cast<PBYTE>(0xffffffff40000000ULL)))
    {
        pbTry = detour_alloc_region_from_hi(pbTarget, pbTarget + 0x40000000U, fEcCode);
    }
#endif

    // Try anything below.
    if (pbTry == nullptr)
    {
        pbTry = detour_alloc_region_from_hi(reinterpret_cast<PBYTE>(pLo), pbTarget, fEcCode);
    }
    // try anything above.
    if (pbTry == nullptr)
    {
        pbTry = detour_alloc_region_from_lo(pbTarget, reinterpret_cast<PBYTE>(pHi), fEcCode);
    }

    return pbTry;
}

PVOID WINAPI DetourAllocateRegionWithinJumpBounds(_In_ LPCVOID pbTarget,
                                                  _Out_ PDWORD pcbAllocatedSize)
{
    PDETOUR_TRAMPOLINE pLo{};
    PDETOUR_TRAMPOLINE pHi{};
#ifdef _M_ARM64EC
    BOOL fEcCode{ detour_is_ec_code(reinterpret_cast<PBYTE>(const_cast<PVOID>(pbTarget))) };
    if (fEcCode)
    {
        detour_find_jmp_bounds_arm64(reinterpret_cast<PBYTE>(const_cast<PVOID>(pbTarget)), &pLo, &pHi);
    }
    else
    {
        detour_find_jmp_bounds(reinterpret_cast<PBYTE>(const_cast<PVOID>(pbTarget)), &pLo, &pHi);
    }
#elif defined(DETOURS_ARM64)
    BOOL fEcCode{ FALSE };
    detour_find_jmp_bounds_arm64(reinterpret_cast<PBYTE>(const_cast<PVOID>(pbTarget)), &pLo, &pHi);
#else
    const BOOL fEcCode{ FALSE };
    detour_find_jmp_bounds(reinterpret_cast<PBYTE>(const_cast<PVOID>(pbTarget)), &pLo, &pHi);
#endif

    PVOID const pbNewlyAllocated{ detour_alloc_trampoline_allocate_new(reinterpret_cast<PBYTE>(const_cast<PVOID>(pbTarget)), pLo, pHi, fEcCode) };
    if (pbNewlyAllocated == nullptr)
    {
        DETOUR_TRACE(("Couldn't find available memory region!\n"));
        *pcbAllocatedSize = 0;
        return nullptr;
    }

    *pcbAllocatedSize = DETOUR_REGION_SIZE;
    return pbNewlyAllocated;
}

BOOL WINAPI DetourIsFunctionImported(_In_ PBYTE pbCode,
                                     _In_ PBYTE pbAddress)
{
    return detour_is_imported(pbCode, pbAddress);
}

[[nodiscard]] static PDETOUR_TRAMPOLINE detour_alloc_trampoline(PBYTE pbTarget, BOOL fEcCode)
{
    // We have to place trampolines within +/- 2GB of target.

    PDETOUR_TRAMPOLINE pLo{};
    PDETOUR_TRAMPOLINE pHi{};

#ifdef _M_ARM64EC
    if (fEcCode)
    {
        detour_find_jmp_bounds_arm64(pbTarget, &pLo, &pHi);
    }
    else
    {
        detour_find_jmp_bounds(pbTarget, &pLo, &pHi);
    }
#elif defined(DETOURS_ARM64)
    detour_find_jmp_bounds_arm64(pbTarget, &pLo, &pHi);
#else
    detour_find_jmp_bounds(pbTarget, &pLo, &pHi);
#endif

    PDETOUR_TRAMPOLINE pTrampoline{ nullptr };

    // Insure that there is a default region.
    if ((s_pRegion == nullptr) && (s_pRegions != nullptr))
    {
        s_pRegion = s_pRegions;
    }

#ifdef _M_ARM64EC
    if ((s_pRegion != nullptr) && (s_pRegion->fEcCode != fEcCode))
    {
        s_pRegion = nullptr;
    }
#endif

    // First check the default region for an valid free block.
    if ((s_pRegion != nullptr) && (s_pRegion->pFree != nullptr) &&
        (s_pRegion->pFree >= pLo) && (s_pRegion->pFree <= pHi))
    {

    found_region:
        pTrampoline = s_pRegion->pFree;
        // do a last sanity check on region.
        if ((pTrampoline < pLo) || (pTrampoline > pHi))
        {
            return nullptr;
        }
        s_pRegion->pFree = reinterpret_cast<PDETOUR_TRAMPOLINE>(pTrampoline->pbRemain);
        std::memset(pTrampoline, 0xccU, sizeof(*pTrampoline));
        return pTrampoline;
    }

    // Then check the existing regions for a valid free block.
    for (s_pRegion = s_pRegions; s_pRegion != nullptr; s_pRegion = s_pRegion->pNext)
    {
        if ((s_pRegion != nullptr) && (s_pRegion->pFree != nullptr) &&
#ifdef _M_ARM64EC
            (s_pRegion->fEcCode == fEcCode) &&
#endif
            (s_pRegion->pFree >= pLo) && (s_pRegion->pFree <= pHi))
        {
            goto found_region;
        }
    }

    // We need to allocate a new region.

    // Round pbTarget down to 64KB block.
    // /RTCc RuntimeChecks breaks PtrToUlong.
    pbTarget = pbTarget - static_cast<ULONG>(reinterpret_cast<ULONG_PTR>(pbTarget) & 0xffffU);

    PVOID const pbNewlyAllocated{
        detour_alloc_trampoline_allocate_new(pbTarget, pLo, pHi, fEcCode) };
    if (pbNewlyAllocated != nullptr)
    {
        s_pRegion = static_cast<DETOUR_REGION*>(pbNewlyAllocated);
        s_pRegion->dwSignature = DETOUR_REGION_SIGNATURE;
        s_pRegion->pFree = nullptr;
#ifdef _M_ARM64EC
        s_pRegion->fEcCode = fEcCode;
#endif
        s_pRegion->pNext = s_pRegions;
        s_pRegions = s_pRegion;
        DETOUR_TRACE(("  Allocated region %p..%p\n\n",
                      s_pRegion, (reinterpret_cast<PBYTE>(s_pRegion)) + DETOUR_REGION_SIZE - 1));

        // Put everything but the first trampoline on the free list.
        PBYTE pFree{ nullptr };
        pTrampoline = (reinterpret_cast<PDETOUR_TRAMPOLINE>(s_pRegion)) + 1;
        for (ULONG i{ DETOUR_TRAMPOLINES_PER_REGION - 1U }; i > 1U; --i)
        {
            pTrampoline[i].pbRemain = pFree;
            pFree = reinterpret_cast<PBYTE>(&pTrampoline[i]);
        }
        s_pRegion->pFree = reinterpret_cast<PDETOUR_TRAMPOLINE>(pFree);
        goto found_region;
    }

    DETOUR_TRACE(("Couldn't find available memory region!\n"));
    return nullptr;
}

static void detour_free_trampoline(PDETOUR_TRAMPOLINE pTrampoline)
{
    PDETOUR_REGION const pRegion{ reinterpret_cast<PDETOUR_REGION>((reinterpret_cast<ULONG_PTR>(pTrampoline) & ~static_cast<ULONG_PTR>(0xffffU))) };

    std::memset(pTrampoline, 0, sizeof(*pTrampoline));
    pTrampoline->pbRemain = reinterpret_cast<PBYTE>(pRegion->pFree);
    pRegion->pFree = pTrampoline;
}

[[nodiscard]] static BOOL detour_is_region_empty(PDETOUR_REGION pRegion)
{
    // Stop if the region isn't a region (this would be bad).
    if (pRegion->dwSignature != DETOUR_REGION_SIGNATURE)
    {
        return FALSE;
    }

    PBYTE const pbRegionBeg{ reinterpret_cast<PBYTE>(pRegion) };
    PBYTE const pbRegionLim{ pbRegionBeg + DETOUR_REGION_SIZE };

    // Stop if any of the trampolines aren't free.
    PDETOUR_TRAMPOLINE const pTrampoline{ (reinterpret_cast<PDETOUR_TRAMPOLINE>(pRegion)) + 1 };
    for (ULONG i{ 0U }; i < DETOUR_TRAMPOLINES_PER_REGION; ++i)
    {
        if ((pTrampoline[i].pbRemain != nullptr) &&
            ((pTrampoline[i].pbRemain < pbRegionBeg) ||
             (pTrampoline[i].pbRemain >= pbRegionLim)))
        {
            return FALSE;
        }
    }

    // OK, the region is empty.
    return TRUE;
}

static void detour_free_unused_trampoline_regions()
{
    PDETOUR_REGION* ppRegionBase{ &s_pRegions };
    PDETOUR_REGION pRegion{ s_pRegions };

    while (pRegion != nullptr)
    {
        if (detour_is_region_empty(pRegion))
        {
            *ppRegionBase = pRegion->pNext;

            VirtualFree(pRegion, 0, MEM_RELEASE);
            s_pRegion = nullptr;
        }
        else
        {
            ppRegionBase = &pRegion->pNext;
        }
        pRegion = *ppRegionBase;
    }
}

///////////////////////////////////////////////////////// Transaction Structs.
//
struct DetourThread
{
    DetourThread* pNext{};
    HANDLE hThread{};
};

struct DetourOperation
{
    DetourOperation* pNext{};
    BOOL fIsRemove{};
#ifdef _M_ARM64EC
    BOOL fTargetArm64Ec{};
#endif
    PBYTE* ppbPointer{};
    PBYTE pbTarget{};
    PDETOUR_TRAMPOLINE pTrampoline{};
    ULONG dwPerm{};
};

static BOOL s_fIgnoreTooSmall{ FALSE };
static BOOL s_fRetainRegions{ FALSE };

static LONG s_nPendingThreadId{ 0 }; // Thread owning pending transaction.
static LONG s_nPendingError{ NO_ERROR };
static PVOID* s_ppPendingError{ nullptr };
static DetourThread* s_pPendingThreads{ nullptr };
static DetourOperation* s_pPendingOperations{ nullptr };

//////////////////////////////////////////////////////////////////////////////
//
PVOID WINAPI DetourCodeFromPointer(_In_ PVOID pPointer,
                                   _Out_opt_ PVOID* ppGlobals)
{
#ifdef _M_ARM64EC
    return detour_skip_jmp_arm64ec(reinterpret_cast<PBYTE>(pPointer), ppGlobals, nullptr);
#elif defined(DETOURS_ARM64)
    return detour_skip_jmp_arm64(reinterpret_cast<PBYTE>(pPointer), ppGlobals);
#else
    return detour_skip_jmp(static_cast<PBYTE>(pPointer), ppGlobals);
#endif
}

[[nodiscard]] static PVOID detour_copy_target_instruction(_In_opt_ PVOID pDst,
                                            _Inout_opt_ PVOID* ppDstPool,
                                            _In_ PVOID pSrc,
                                            _Out_opt_ PVOID* ppTarget,
                                            _Out_opt_ LONG* plExtra,
                                            [[maybe_unused]] BOOL fTargetArm64Ec)
{
#ifdef _M_ARM64EC
    if (fTargetArm64Ec)
    {
        return DetourCopyInstructionARM64(pDst, ppDstPool, pSrc, ppTarget, plExtra);
    }
#else
#endif
    return DetourCopyInstruction(pDst, ppDstPool, pSrc, ppTarget, plExtra);
}

[[nodiscard]] static BOOL detour_does_target_code_end_function(PBYTE pbCode, [[maybe_unused]] BOOL fTargetArm64Ec)
{
#ifdef _M_ARM64EC
    if (fTargetArm64Ec)
    {
        return detour_does_code_end_function_arm64(pbCode);
    }
    return detour_does_code_end_function(pbCode);
#elif defined(DETOURS_ARM64)
    return detour_does_code_end_function_arm64(pbCode);
#else
    return detour_does_code_end_function(pbCode);
#endif
}

[[nodiscard]] static ULONG detour_is_target_code_filler(PBYTE pbCode, [[maybe_unused]] BOOL fTargetArm64Ec)
{
#ifdef _M_ARM64EC
    if (fTargetArm64Ec)
    {
        return detour_is_code_filler_arm64(pbCode);
    }
    return detour_is_code_filler(pbCode);
#elif defined(DETOURS_ARM64)
    return detour_is_code_filler_arm64(pbCode);
#else
    return detour_is_code_filler(pbCode);
#endif
}

//////////////////////////////////////////////////////////// Transaction APIs.
//
BOOL WINAPI DetourSetIgnoreTooSmall(_In_ BOOL fIgnore)
{
    const BOOL fPrevious{ s_fIgnoreTooSmall };
    s_fIgnoreTooSmall = fIgnore;
    return fPrevious;
}

BOOL WINAPI DetourSetRetainRegions(_In_ BOOL fRetain)
{
    const BOOL fPrevious{ s_fRetainRegions };
    s_fRetainRegions = fRetain;
    return fPrevious;
}

PVOID WINAPI DetourSetSystemRegionLowerBound(_In_ PVOID pSystemRegionLowerBound)
{
    PVOID const pPrevious{ s_pSystemRegionLowerBound };
    s_pSystemRegionLowerBound = pSystemRegionLowerBound;
    return pPrevious;
}

PVOID WINAPI DetourSetSystemRegionUpperBound(_In_ PVOID pSystemRegionUpperBound)
{
    PVOID const pPrevious{ s_pSystemRegionUpperBound };
    s_pSystemRegionUpperBound = pSystemRegionUpperBound;
    return pPrevious;
}

LONG WINAPI DetourTransactionBegin()
{
    // Only one transaction is allowed at a time.
    _Benign_race_begin_ if (s_nPendingThreadId != 0)
    {
        return ERROR_INVALID_OPERATION;
    }
    _Benign_race_end_

        // Make sure only one thread can start a transaction.
        if (InterlockedCompareExchange(&s_nPendingThreadId, static_cast<LONG>(GetCurrentThreadId()), 0) != 0)
    {
        return ERROR_INVALID_OPERATION;
    }

    s_pPendingOperations = nullptr;
    s_pPendingThreads = nullptr;
    s_ppPendingError = nullptr;

    // Make sure the trampoline pages are writable.
    s_nPendingError = detour_writable_trampoline_regions();

    return s_nPendingError;
}

LONG WINAPI DetourTransactionAbort()
{
    if (s_nPendingThreadId != static_cast<LONG>(GetCurrentThreadId()))
    {
        return ERROR_INVALID_OPERATION;
    }

    // Restore all of the page permissions.
    for (DetourOperation* o{ s_pPendingOperations }; o != nullptr;)
    {
        // We don't care if this fails, because the code is still accessible.
        DWORD dwOld{};
        VirtualProtect(o->pbTarget, o->pTrampoline->cbRestore,
                       o->dwPerm, &dwOld);

        if (!o->fIsRemove)
        {
            if (o->pTrampoline)
            {
                detour_free_trampoline(o->pTrampoline);
                o->pTrampoline = nullptr;
            }
        }

        DetourOperation* n{ o->pNext };
        delete o;
        o = n;
    }
    s_pPendingOperations = nullptr;

    // Make sure the trampoline pages are no longer writable.
    detour_runnable_trampoline_regions();

    // Resume any suspended threads.
    for (DetourThread* t{ s_pPendingThreads }; t != nullptr;)
    {
        // There is nothing we can do if this fails.
        ResumeThread(t->hThread);

        DetourThread* n{ t->pNext };
        delete t;
        t = n;
    }
    s_pPendingThreads = nullptr;
    s_nPendingThreadId = 0;

    return NO_ERROR;
}

LONG WINAPI DetourTransactionCommit()
{
    return DetourTransactionCommitEx(nullptr);
}

[[nodiscard]] static BYTE detour_align_from_trampoline(PDETOUR_TRAMPOLINE pTrampoline, BYTE obTrampoline)
{
    for (std::size_t n{ 0U }; n < ARRAYSIZE(pTrampoline->rAlign); ++n)
    {
        if (pTrampoline->rAlign[n].obTrampoline == obTrampoline)
        {
            return pTrampoline->rAlign[n].obTarget;
        }
    }
    return 0U;
}

[[nodiscard]] static LONG detour_align_from_target(PDETOUR_TRAMPOLINE pTrampoline, LONG obTarget)
{
    for (std::size_t n{ 0U }; n < ARRAYSIZE(pTrampoline->rAlign); ++n)
    {
        if (pTrampoline->rAlign[n].obTarget == obTarget)
        {
            return pTrampoline->rAlign[n].obTrampoline;
        }
    }
    return 0;
}

LONG WINAPI DetourTransactionCommitEx(_Out_opt_ PVOID** pppFailedPointer)
{
    if (pppFailedPointer != nullptr)
    {
        // Used to get the last error.
        *pppFailedPointer = s_ppPendingError;
    }
    if (s_nPendingThreadId != static_cast<LONG>(GetCurrentThreadId()))
    {
        return ERROR_INVALID_OPERATION;
    }

    // If any of the pending operations failed, then we abort the whole transaction.
    if (s_nPendingError != NO_ERROR)
    {
        DETOUR_BREAK();
        DetourTransactionAbort();
        return s_nPendingError;
    }

    // Common variables.
    DetourOperation* o{};
    DetourThread* t{};
    BOOL freed{ FALSE };

    // Insert or remove each of the detours.
    for (o = s_pPendingOperations; o != nullptr; o = o->pNext)
    {
        if (o->fIsRemove)
        {
            CopyMemory(o->pbTarget,
                       o->pTrampoline->rbRestore,
                       o->pTrampoline->cbRestore);
#ifdef DETOURS_IA64
            *o->ppbPointer = reinterpret_cast<PBYTE>(o->pTrampoline)->ppldTarget;
#endif // DETOURS_IA64

#ifdef DETOURS_X86
            *o->ppbPointer = o->pbTarget;
#endif // DETOURS_X86

#ifdef DETOURS_X64
            *o->ppbPointer = o->pbTarget;
#endif // DETOURS_X64

#ifdef DETOURS_ARM
            *o->ppbPointer = DETOURS_PBYTE_TO_PFUNC(o->pbTarget);
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
            *o->ppbPointer = o->pbTarget;
#endif // DETOURS_ARM
        }
        else
        {
            DETOUR_TRACE(("detours: pbTramp =%p, pbRemain=%p, pbDetour=%p, cbRestore=%u\n",
                          o->pTrampoline,
                          o->pTrampoline->pbRemain,
                          o->pTrampoline->pbDetour,
                          o->pTrampoline->cbRestore));

            DETOUR_TRACE(("detours: pbTarget=%p: "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x [before]\n",
                          o->pbTarget,
                          o->pbTarget[0], o->pbTarget[1], o->pbTarget[2], o->pbTarget[3],
                          o->pbTarget[4], o->pbTarget[5], o->pbTarget[6], o->pbTarget[7],
                          o->pbTarget[8], o->pbTarget[9], o->pbTarget[10], o->pbTarget[11]));

#ifdef DETOURS_IA64
            (reinterpret_cast<DETOUR_IA64_BUNDLE*>(o->pbTarget))
                ->SetBrl(reinterpret_cast<UINT64>(&o->pTrampoline->bAllocFrame));
            *o->ppbPointer = reinterpret_cast<PBYTE>(&o->pTrampoline->pldTrampoline);
#endif // DETOURS_IA64

#ifdef DETOURS_X64
#ifdef _M_ARM64EC
            if (o->fTargetArm64Ec)
            {
                [[maybe_unused]] PBYTE pbCode{ detour_gen_jmp_indirect_arm64(o->pbTarget, reinterpret_cast<ULONG64*>(&(o->pTrampoline->pbDetour))) };
                pbCode = detour_gen_brk_arm64(pbCode, o->pTrampoline->pbRemain);
                *o->ppbPointer = o->pTrampoline->rbCode;
            }
            else
            {
#endif
                detour_gen_jmp_indirect(o->pTrampoline->rbCodeIn, &o->pTrampoline->pbDetour);
                [[maybe_unused]] PBYTE pbCode{ detour_gen_jmp_immediate(o->pbTarget, o->pTrampoline->rbCodeIn) };
                pbCode = detour_gen_brk(pbCode, o->pTrampoline->pbRemain);
                *o->ppbPointer = o->pTrampoline->rbCode;
#ifdef _M_ARM64EC
            }
#endif
#endif // DETOURS_X64

#ifdef DETOURS_X86
            [[maybe_unused]] PBYTE pbCode{ detour_gen_jmp_immediate(o->pbTarget, o->pTrampoline->pbDetour) };
            pbCode = detour_gen_brk(pbCode, o->pTrampoline->pbRemain);
            *o->ppbPointer = o->pTrampoline->rbCode;
#endif // DETOURS_X86

#ifdef DETOURS_ARM
            [[maybe_unused]] PBYTE pbCode{ detour_gen_jmp_immediate(o->pbTarget, nullptr, o->pTrampoline->pbDetour) };
            pbCode = detour_gen_brk(pbCode, o->pTrampoline->pbRemain);
            *o->ppbPointer = DETOURS_PBYTE_TO_PFUNC(o->pTrampoline->rbCode);
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
            [[maybe_unused]] PBYTE pbCode{ detour_gen_jmp_indirect_arm64(o->pbTarget, reinterpret_cast<ULONG64*>(&(o->pTrampoline->pbDetour))) };
            pbCode = detour_gen_brk_arm64(pbCode, o->pTrampoline->pbRemain);
            *o->ppbPointer = o->pTrampoline->rbCode;
#endif // DETOURS_ARM64

            DETOUR_TRACE(("detours: pbTarget=%p: "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x [after]\n",
                          o->pbTarget,
                          o->pbTarget[0], o->pbTarget[1], o->pbTarget[2], o->pbTarget[3],
                          o->pbTarget[4], o->pbTarget[5], o->pbTarget[6], o->pbTarget[7],
                          o->pbTarget[8], o->pbTarget[9], o->pbTarget[10], o->pbTarget[11]));

            DETOUR_TRACE(("detours: pbTramp =%p: "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x\n",
                          o->pTrampoline,
                          o->pTrampoline->rbCode[0], o->pTrampoline->rbCode[1],
                          o->pTrampoline->rbCode[2], o->pTrampoline->rbCode[3],
                          o->pTrampoline->rbCode[4], o->pTrampoline->rbCode[5],
                          o->pTrampoline->rbCode[6], o->pTrampoline->rbCode[7],
                          o->pTrampoline->rbCode[8], o->pTrampoline->rbCode[9],
                          o->pTrampoline->rbCode[10], o->pTrampoline->rbCode[11]));

#ifdef DETOURS_IA64
            DETOUR_TRACE(("\n"));
            DETOUR_TRACE(("detours:  &pldTrampoline  =%p\n",
                          &o->pTrampoline->pldTrampoline));
            DETOUR_TRACE(("detours:  &bMovlTargetGp  =%p [%p]\n",
                          &o->pTrampoline->bMovlTargetGp,
                          o->pTrampoline->bMovlTargetGp.GetMovlGp()));
            DETOUR_TRACE(("detours:  &rbCode         =%p [%p]\n",
                          &o->pTrampoline->rbCode,
                          (reinterpret_cast<DETOUR_IA64_BUNDLE&>(o->pTrampoline->rbCode)).GetBrlTarget()));
            DETOUR_TRACE(("detours:  &bBrlRemainEip  =%p [%p]\n",
                          &o->pTrampoline->bBrlRemainEip,
                          o->pTrampoline->bBrlRemainEip.GetBrlTarget()));
            DETOUR_TRACE(("detours:  &bMovlDetourGp  =%p [%p]\n",
                          &o->pTrampoline->bMovlDetourGp,
                          o->pTrampoline->bMovlDetourGp.GetMovlGp()));
            DETOUR_TRACE(("detours:  &bBrlDetourEip  =%p [%p]\n",
                          &o->pTrampoline->bCallDetour,
                          o->pTrampoline->bCallDetour.GetBrlTarget()));
            DETOUR_TRACE(("detours:  pldDetour       =%p [%p]\n",
                          o->pTrampoline->ppldDetour->EntryPoint,
                          o->pTrampoline->ppldDetour->GlobalPointer));
            DETOUR_TRACE(("detours:  pldTarget       =%p [%p]\n",
                          o->pTrampoline->ppldTarget->EntryPoint,
                          o->pTrampoline->ppldTarget->GlobalPointer));
            DETOUR_TRACE(("detours:  pbRemain        =%p\n",
                          o->pTrampoline->pbRemain));
            DETOUR_TRACE(("detours:  pbDetour        =%p\n",
                          o->pTrampoline->pbDetour));
            DETOUR_TRACE(("\n"));
#endif // DETOURS_IA64
        }
    }

#undef DETOURS_EIP
#undef DETOURS_CONTEXT_FLAGS

#ifdef DETOURS_X86
#define DETOURS_EIP Eip
#define DETOURS_CONTEXT_FLAGS CONTEXT_CONTROL
#endif // DETOURS_X86

#ifdef DETOURS_X64
#define DETOURS_EIP Rip
#define DETOURS_CONTEXT_FLAGS (CONTEXT_CONTROL | CONTEXT_INTEGER)
#endif // DETOURS_X64

#ifdef DETOURS_IA64
#define DETOURS_EIP StIIP
#define DETOURS_CONTEXT_FLAGS CONTEXT_CONTROL
#endif // DETOURS_IA64

#ifdef DETOURS_ARM
#define DETOURS_EIP Pc
#define DETOURS_CONTEXT_FLAGS CONTEXT_CONTROL
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
#define DETOURS_EIP Pc
#define DETOURS_CONTEXT_FLAGS (CONTEXT_CONTROL | CONTEXT_INTEGER)
#endif // DETOURS_ARM64

    using DETOURS_EIP_TYPE = ULONG_PTR;

    // Update any suspended threads.
    for (t = s_pPendingThreads; t != nullptr; t = t->pNext)
    {
        CONTEXT cxt{};
        cxt.ContextFlags = DETOURS_CONTEXT_FLAGS;
        if (GetThreadContext(t->hThread, &cxt))
        {
            for (o = s_pPendingOperations; o != nullptr; o = o->pNext)
            {
                if (o->fIsRemove)
                {
                    if ((cxt.DETOURS_EIP >= static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pTrampoline))) &&
                        (cxt.DETOURS_EIP < static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pTrampoline) + sizeof(*o->pTrampoline))))
                    {

                        cxt.DETOURS_EIP = static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pbTarget) + detour_align_from_trampoline(o->pTrampoline,
                                                                                                                                                static_cast<BYTE>(cxt.DETOURS_EIP - static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pTrampoline)))));

                        SetThreadContext(t->hThread, &cxt);
                    }
                }
                else
                {
                    if ((cxt.DETOURS_EIP >= static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pbTarget))) &&
                        (cxt.DETOURS_EIP < static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pbTarget) + o->pTrampoline->cbRestore)))
                    {

                        cxt.DETOURS_EIP = static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pTrampoline) + detour_align_from_target(o->pTrampoline,
                                                                                                                                               static_cast<BYTE>(cxt.DETOURS_EIP - static_cast<DETOURS_EIP_TYPE>(reinterpret_cast<ULONG_PTR>(o->pbTarget)))));

                        SetThreadContext(t->hThread, &cxt);
                    }
                }
            }
        }
#undef DETOURS_EIP
    }

    // Restore all of the page permissions and flush the icache.
    HANDLE const hProcess{ GetCurrentProcess() };
    for (o = s_pPendingOperations; o != nullptr;)
    {
        // We don't care if this fails, because the code is still accessible.
        DWORD dwOld{};
        VirtualProtect(o->pbTarget, o->pTrampoline->cbRestore, o->dwPerm, &dwOld);
        FlushInstructionCache(hProcess, o->pbTarget, o->pTrampoline->cbRestore);

        if ((o->fIsRemove) && (o->pTrampoline != nullptr))
        {
            detour_free_trampoline(o->pTrampoline);
            o->pTrampoline = nullptr;
            freed = true;
        }

        DetourOperation* n{ o->pNext };
        delete o;
        o = n;
    }
    s_pPendingOperations = nullptr;

    // Free any trampoline regions that are now unused.
    if ((freed) && (!s_fRetainRegions))
    {
        detour_free_unused_trampoline_regions();
    }

    // Make sure the trampoline pages are no longer writable.
    detour_runnable_trampoline_regions();

    // Resume any suspended threads.
    for (t = s_pPendingThreads; t != nullptr;)
    {
        // There is nothing we can do if this fails.
        ResumeThread(t->hThread);

        DetourThread* n{ t->pNext };
        delete t;
        t = n;
    }
    s_pPendingThreads = nullptr;
    s_nPendingThreadId = 0;

    if (pppFailedPointer != nullptr)
    {
        *pppFailedPointer = s_ppPendingError;
    }

    return s_nPendingError;
}

LONG WINAPI DetourUpdateThread(_In_ HANDLE hThread)
{
    LONG error{};

    // If any of the pending operations failed, then we don't need to do this.
    if (s_nPendingError != NO_ERROR)
    {
        return s_nPendingError;
    }

    // Silently (and safely) drop any attempt to suspend our own thread.
    if (hThread == GetCurrentThread())
    {
        return NO_ERROR;
    }

    DetourThread* t{ new NOTHROW DetourThread };
    if (t == nullptr)
    {
        error = ERROR_NOT_ENOUGH_MEMORY;
    fail:
        if (t != nullptr)
        {
            delete t;
            t = nullptr;
        }
        s_nPendingError = error;
        s_ppPendingError = nullptr;
        DETOUR_BREAK();
        return error;
    }

    if (SuspendThread(hThread) == static_cast<DWORD>(-1))
    {
        error = GetLastError();
        DETOUR_BREAK();
        goto fail;
    }

    t->hThread = hThread;
    t->pNext = s_pPendingThreads;
    s_pPendingThreads = t;

    return NO_ERROR;
}

///////////////////////////////////////////////////////////// Transacted APIs.
//
LONG WINAPI DetourAttach(_Inout_ PVOID* ppPointer,
                         _In_ PVOID pDetour)
{
    return DetourAttachEx(ppPointer, pDetour, nullptr, nullptr, nullptr);
}

LONG WINAPI DetourAttachEx(_Inout_ PVOID* ppPointer,
                           _In_ PVOID pDetour,
                           _Out_opt_ PDETOUR_TRAMPOLINE* ppRealTrampoline,
                           _Out_opt_ PVOID* ppRealTarget,
                           _Out_opt_ PVOID* ppRealDetour)
{
    LONG error{ NO_ERROR };

    if (ppRealTrampoline != nullptr)
    {
        *ppRealTrampoline = nullptr;
    }
    if (ppRealTarget != nullptr)
    {
        *ppRealTarget = nullptr;
    }
    if (ppRealDetour != nullptr)
    {
        *ppRealDetour = nullptr;
    }
    if (pDetour == nullptr)
    {
        DETOUR_TRACE(("empty detour\n"));
        return ERROR_INVALID_PARAMETER;
    }

    if (s_nPendingThreadId != static_cast<LONG>(GetCurrentThreadId()))
    {
        DETOUR_TRACE(("transaction conflict with thread id=%ld\n", s_nPendingThreadId));
        return ERROR_INVALID_OPERATION;
    }

    // If any of the pending operations failed, then we don't need to do this.
    if (s_nPendingError != NO_ERROR)
    {
        DETOUR_TRACE(("pending transaction error=%ld\n", s_nPendingError));
        return s_nPendingError;
    }

    if (ppPointer == nullptr)
    {
        DETOUR_TRACE(("ppPointer is null\n"));
        return ERROR_INVALID_HANDLE;
    }
    if (*ppPointer == nullptr)
    {
        error = ERROR_INVALID_HANDLE;
        s_nPendingError = error;
        s_ppPendingError = ppPointer;
        DETOUR_TRACE(("*ppPointer is null (ppPointer=%p)\n", ppPointer));
        DETOUR_BREAK();
        return error;
    }

    PBYTE pbTarget{ static_cast<PBYTE>(*ppPointer) };
    PDETOUR_TRAMPOLINE pTrampoline{ nullptr };
    DetourOperation* o{ nullptr };
    const BOOL fTargetArm64Ec{ FALSE };

#ifdef DETOURS_IA64
    PPLABEL_DESCRIPTOR ppldDetour{ reinterpret_cast<PPLABEL_DESCRIPTOR>(pDetour) };
    PPLABEL_DESCRIPTOR ppldTarget{ reinterpret_cast<PPLABEL_DESCRIPTOR>(pbTarget) };
    PVOID pDetourGlobals{ nullptr };
    PVOID pTargetGlobals{ nullptr };

    pDetour = reinterpret_cast<PBYTE>(DetourCodeFromPointer(ppldDetour, &pDetourGlobals));
    pbTarget = reinterpret_cast<PBYTE>(DetourCodeFromPointer(ppldTarget, &pTargetGlobals));
    DETOUR_TRACE(("  ppldDetour=%p, code=%p [gp=%p]\n",
                  ppldDetour, pDetour, pDetourGlobals));
    DETOUR_TRACE(("  ppldTarget=%p, code=%p [gp=%p]\n",
                  ppldTarget, pbTarget, pTargetGlobals));
#else // DETOURS_IA64
#ifdef _M_ARM64EC
    BOOL fDetourArm64Ec{};
    pbTarget = detour_skip_jmp_arm64ec(pbTarget, nullptr, &fTargetArm64Ec);
    pDetour = detour_skip_jmp_arm64ec(reinterpret_cast<PBYTE>(pDetour), nullptr, &fDetourArm64Ec);
    if ((fTargetArm64Ec) && (!fDetourArm64Ec))
    {
        error = ERROR_NOT_SUPPORTED;
        DETOUR_BREAK();
        goto fail;
    }
#elif defined(DETOURS_X64)
    if (detour_is_ec_code(pbTarget))
    {
        error = ERROR_NOT_SUPPORTED;
        goto fail;
    }
    pbTarget = static_cast<PBYTE>(DetourCodeFromPointer(pbTarget, nullptr));
    if (detour_is_ec_code(pbTarget))
    {
        error = ERROR_NOT_SUPPORTED;
        goto fail;
    }
    pDetour = DetourCodeFromPointer(pDetour, nullptr);
#else
    pbTarget = reinterpret_cast<PBYTE>(DetourCodeFromPointer(pbTarget, nullptr));
    pDetour = DetourCodeFromPointer(pDetour, nullptr);
#endif
#endif // !DETOURS_IA64

    // Don't follow a jump if its destination is the target function.
    // This happens when the detour does nothing other than call the target.
    if (pDetour == reinterpret_cast<PVOID>(pbTarget))
    {
        if (s_fIgnoreTooSmall)
        {
            goto stop;
        }
        else
        {
            DETOUR_BREAK();
            goto fail;
        }
    }

    if (ppRealTarget != nullptr)
    {
        *ppRealTarget = pbTarget;
    }
    if (ppRealDetour != nullptr)
    {
        *ppRealDetour = pDetour;
    }

    o = new NOTHROW DetourOperation;
    if (o == nullptr)
    {
        error = ERROR_NOT_ENOUGH_MEMORY;
    fail:
        s_nPendingError = error;
        DETOUR_BREAK();
    stop:
        if (pTrampoline != nullptr)
        {
            detour_free_trampoline(pTrampoline);
            pTrampoline = nullptr;
            if (ppRealTrampoline != nullptr)
            {
                *ppRealTrampoline = nullptr;
            }
        }
        if (o != nullptr)
        {
            delete o;
            o = nullptr;
        }
        if (ppRealDetour != nullptr)
        {
            *ppRealDetour = nullptr;
        }
        if (ppRealTarget != nullptr)
        {
            *ppRealTarget = nullptr;
        }
        s_ppPendingError = ppPointer;
        return error;
    }

    pTrampoline = detour_alloc_trampoline(pbTarget, fTargetArm64Ec);
    if (pTrampoline == nullptr)
    {
        error = ERROR_NOT_ENOUGH_MEMORY;
        DETOUR_BREAK();
        goto fail;
    }

    if (ppRealTrampoline != nullptr)
    {
        *ppRealTrampoline = pTrampoline;
    }

    DETOUR_TRACE(("detours: pbTramp=%p, pDetour=%p\n", pTrampoline, pDetour));

    std::memset(pTrampoline->rAlign, 0, sizeof(pTrampoline->rAlign));

    // Determine the number of movable target instructions.
    PBYTE pbSrc{ pbTarget };
    PBYTE pbTrampoline{ pTrampoline->rbCode };
#ifdef DETOURS_IA64
    PBYTE pbPool{ reinterpret_cast<PBYTE>(&pTrampoline->bBranchIslands + 1) };
#else
    PBYTE pbPool{ pbTrampoline + sizeof(pTrampoline->rbCode) };
#endif
    ULONG cbTarget{ 0U };
    const ULONG cbJump{
#ifdef _M_ARM64EC
        fTargetArm64Ec ? SIZE_OF_JMP_ARM64 :
#endif
                       SIZE_OF_JMP };
    ULONG nAlign{ 0U };

#ifdef DETOURS_ARM
    // On ARM, we need an extra instruction when the function isn't 32-bit aligned.
    // Check if the existing code is another detour (or at least a similar
    // "ldr pc, [PC+0]" jump.
    if ((reinterpret_cast<ULONG>(pbTarget) & 2U) != 0U)
    {
        cbJump += 2U;

        ULONG op{ fetch_thumb_opcode(pbSrc) };
        if (op == 0xbf00U)
        {
            op = fetch_thumb_opcode(pbSrc + 2);
            if (op == 0xf8dff000U)
            { // LDR PC,[PC]
                *(reinterpret_cast<PUSHORT&>(pbTrampoline))++ = *(reinterpret_cast<PUSHORT&>(pbSrc))++;
                *(reinterpret_cast<PULONG&>(pbTrampoline))++ = *(reinterpret_cast<PULONG&>(pbSrc))++;
                *(reinterpret_cast<PULONG&>(pbTrampoline))++ = *(reinterpret_cast<PULONG&>(pbSrc))++;
                cbTarget = static_cast<LONG>(pbSrc - pbTarget);
                // We will fall through the "while" because cbTarget is now >= cbJump.
            }
        }
    }
    else
    {
        ULONG op{ fetch_thumb_opcode(pbSrc) };
        if (op == 0xf8dff000U)
        { // LDR PC,[PC]
            *(reinterpret_cast<PULONG&>(pbTrampoline))++ = *(reinterpret_cast<PULONG&>(pbSrc))++;
            *(reinterpret_cast<PULONG&>(pbTrampoline))++ = *(reinterpret_cast<PULONG&>(pbSrc))++;
            cbTarget = static_cast<LONG>(pbSrc - pbTarget);
            // We will fall through the "while" because cbTarget is now >= cbJump.
        }
    }
#endif

    while (cbTarget < cbJump)
    {
        PBYTE const pbOp{ pbSrc };
        LONG lExtra{ 0 };

        DETOUR_TRACE((" detour_copy_target_instruction(%p,%p)\n",
                      pbTrampoline, pbSrc));
        pbSrc = static_cast<PBYTE>(detour_copy_target_instruction(
            pbTrampoline, reinterpret_cast<PVOID*>(&pbPool), pbSrc, nullptr, &lExtra, fTargetArm64Ec));
        DETOUR_TRACE((" detour_copy_target_instruction() = %p (%d bytes)\n",
                      pbSrc, static_cast<int>((pbSrc - pbOp))));
        pbTrampoline += (pbSrc - pbOp) + lExtra;
        cbTarget = static_cast<LONG>(pbSrc - pbTarget);
        pTrampoline->rAlign[nAlign].obTarget = static_cast<BYTE>(cbTarget);
        pTrampoline->rAlign[nAlign].obTrampoline = static_cast<BYTE>(pbTrampoline - pTrampoline->rbCode);
        ++nAlign;

        if (nAlign >= ARRAYSIZE(pTrampoline->rAlign))
        {
            break;
        }

        if (detour_does_target_code_end_function(pbOp, fTargetArm64Ec))
        {
            break;
        }
    }

    // Consume, but don't duplicate padding if it is needed and available.
    while (cbTarget < cbJump)
    {
        const LONG cFiller(detour_is_target_code_filler(pbSrc, fTargetArm64Ec));
        if (cFiller == 0)
        {
            break;
        }

        pbSrc += cFiller;
        cbTarget = static_cast<LONG>(pbSrc - pbTarget);
    }

#if DETOUR_DEBUG
    {
        DETOUR_TRACE((" detours: rAlign ["));
        for (std::size_t n{ 0U }; n < ARRAYSIZE(pTrampoline->rAlign); ++n)
        {
            if ((pTrampoline->rAlign[n].obTarget == 0U) &&
                (pTrampoline->rAlign[n].obTrampoline == 0U))
            {
                break;
            }
            DETOUR_TRACE((" %u/%u",
                          pTrampoline->rAlign[n].obTarget,
                          pTrampoline->rAlign[n].obTrampoline));
        }
        DETOUR_TRACE((" ]\n"));
    }
#endif

    if ((cbTarget < cbJump) || (nAlign > ARRAYSIZE(pTrampoline->rAlign)))
    {
        // Too few instructions.

        error = ERROR_INVALID_BLOCK;
        if (s_fIgnoreTooSmall)
        {
            goto stop;
        }
        else
        {
            DETOUR_BREAK();
            goto fail;
        }
    }

    if (pbTrampoline > pbPool)
    {
        __debugbreak();
    }

    pTrampoline->cbCode = static_cast<BYTE>(pbTrampoline - pTrampoline->rbCode);
    pTrampoline->cbRestore = static_cast<BYTE>(cbTarget);
    CopyMemory(pTrampoline->rbRestore, pbTarget, cbTarget);

#if !defined(DETOURS_IA64)
    if (cbTarget > sizeof(pTrampoline->rbCode) - cbJump)
    {
        // Too many instructions.
        error = ERROR_INVALID_HANDLE;
        DETOUR_BREAK();
        goto fail;
    }
#endif // !DETOURS_IA64

    pTrampoline->pbRemain = pbTarget + cbTarget;
    pTrampoline->pbDetour = static_cast<PBYTE>(pDetour);

#ifdef DETOURS_IA64
    pTrampoline->ppldDetour = ppldDetour;
    pTrampoline->ppldTarget = ppldTarget;
    pTrampoline->pldTrampoline.EntryPoint = reinterpret_cast<UINT64>(&pTrampoline->bMovlTargetGp);
    pTrampoline->pldTrampoline.GlobalPointer = reinterpret_cast<UINT64>(pDetourGlobals);

    (reinterpret_cast<DETOUR_IA64_BUNDLE*>(pTrampoline->rbCode))->SetStop();

    pTrampoline->bMovlTargetGp.SetMovlGp(reinterpret_cast<UINT64>(pTargetGlobals));
    pTrampoline->bBrlRemainEip.SetBrl(reinterpret_cast<UINT64>(pTrampoline->pbRemain));

    // Alloc frame:      alloc r41=ar.pfs,11,0,8,0; mov r40=rp
    pTrampoline->bAllocFrame.wide[0] = 0x00000580164d480cULL;
    pTrampoline->bAllocFrame.wide[1] = 0x00c4000500000200ULL;
    // save r36, r37, r38.
    pTrampoline->bSave37to39.wide[0] = 0x031021004e019001ULL;
    pTrampoline->bSave37to39.wide[1] = 0x8401280600420098ULL;
    // save r34,r35,r36: adds r47=0,r36; adds r46=0,r35; adds r45=0,r34
    pTrampoline->bSave34to36.wide[0] = 0x02e0210048017800ULL;
    pTrampoline->bSave34to36.wide[1] = 0x84011005a042008cULL;
    // save gp,r32,r33"  adds r44=0,r33; adds r43=0,r32; adds r42=0,gp ;;
    pTrampoline->bSaveGPto33.wide[0] = 0x02b0210042016001ULL;
    pTrampoline->bSaveGPto33.wide[1] = 0x8400080540420080ULL;
    // set detour GP.
    pTrampoline->bMovlDetourGp.SetMovlGp(reinterpret_cast<UINT64>(pDetourGlobals));
    // call detour:      brl.call.sptk.few rp=detour ;;
    pTrampoline->bCallDetour.wide[0] = 0x0000000100000005ULL;
    pTrampoline->bCallDetour.wide[1] = 0xd000001000000000ULL;
    pTrampoline->bCallDetour.SetBrlTarget(reinterpret_cast<UINT64>(pDetour));
    // pop frame & gp:   adds gp=0,r42; mov rp=r40,+0;; mov.i ar.pfs=r41
    pTrampoline->bPopFrameGp.wide[0] = 0x4000210054000802ULL;
    pTrampoline->bPopFrameGp.wide[1] = 0x00aa029000038005ULL;
    // return to caller: br.ret.sptk.many rp ;;
    pTrampoline->bReturn.wide[0] = 0x0000000100000019ULL;
    pTrampoline->bReturn.wide[1] = 0x0084000880000200ULL;

    DETOUR_TRACE(("detours: &bMovlTargetGp=%p\n", &pTrampoline->bMovlTargetGp));
    DETOUR_TRACE(("detours: &bMovlDetourGp=%p\n", &pTrampoline->bMovlDetourGp));
#endif // DETOURS_IA64

    pbTrampoline = pTrampoline->rbCode + pTrampoline->cbCode;
#ifdef DETOURS_X64
#ifdef _M_ARM64EC
    if (fTargetArm64Ec)
    {
        pbTrampoline = detour_gen_jmp_immediate_arm64(pbTrampoline, &pbPool, pTrampoline->pbRemain);
        pbTrampoline = detour_gen_brk_arm64(pbTrampoline, pbPool);
    }
    else
    {
#endif
        pbTrampoline = detour_gen_jmp_indirect(pbTrampoline, &pTrampoline->pbRemain);
        pbTrampoline = detour_gen_brk(pbTrampoline, pbPool);
#ifdef _M_ARM64EC
    }
#endif
#endif // DETOURS_X64

#ifdef DETOURS_X86
    pbTrampoline = detour_gen_jmp_immediate(pbTrampoline, pTrampoline->pbRemain);
    pbTrampoline = detour_gen_brk(pbTrampoline, pbPool);
#endif // DETOURS_X86

#ifdef DETOURS_ARM
    pbTrampoline = detour_gen_jmp_immediate(pbTrampoline, &pbPool, pTrampoline->pbRemain);
    pbTrampoline = detour_gen_brk(pbTrampoline, pbPool);
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
    pbTrampoline = detour_gen_jmp_immediate_arm64(pbTrampoline, &pbPool, pTrampoline->pbRemain);
    pbTrampoline = detour_gen_brk_arm64(pbTrampoline, pbPool);
#endif // DETOURS_ARM64

    DWORD dwOld{ 0U };
    if (!VirtualProtect(pbTarget, cbTarget, PAGE_EXECUTE_READWRITE, &dwOld))
    {
        error = GetLastError();
        DETOUR_BREAK();
        goto fail;
    }

    DETOUR_TRACE(("detours: pbTarget=%p: "
                  "%02x %02x %02x %02x "
                  "%02x %02x %02x %02x "
                  "%02x %02x %02x %02x\n",
                  pbTarget,
                  pbTarget[0], pbTarget[1], pbTarget[2], pbTarget[3],
                  pbTarget[4], pbTarget[5], pbTarget[6], pbTarget[7],
                  pbTarget[8], pbTarget[9], pbTarget[10], pbTarget[11]));
    DETOUR_TRACE(("detours: pbTramp =%p: "
                  "%02x %02x %02x %02x "
                  "%02x %02x %02x %02x "
                  "%02x %02x %02x %02x\n",
                  pTrampoline,
                  pTrampoline->rbCode[0], pTrampoline->rbCode[1],
                  pTrampoline->rbCode[2], pTrampoline->rbCode[3],
                  pTrampoline->rbCode[4], pTrampoline->rbCode[5],
                  pTrampoline->rbCode[6], pTrampoline->rbCode[7],
                  pTrampoline->rbCode[8], pTrampoline->rbCode[9],
                  pTrampoline->rbCode[10], pTrampoline->rbCode[11]));

    o->fIsRemove = FALSE;
#ifdef _M_ARM64EC
    o->fTargetArm64Ec = fTargetArm64Ec;
#endif
    o->ppbPointer = reinterpret_cast<PBYTE*>(ppPointer);
    o->pTrampoline = pTrampoline;
    o->pbTarget = pbTarget;
    o->dwPerm = dwOld;
    o->pNext = s_pPendingOperations;
    s_pPendingOperations = o;

    return NO_ERROR;
}

LONG WINAPI DetourDetach(_Inout_ PVOID* ppPointer,
                         _In_ PVOID pDetour)
{
    LONG error{ NO_ERROR };

    if (s_nPendingThreadId != static_cast<LONG>(GetCurrentThreadId()))
    {
        return ERROR_INVALID_OPERATION;
    }

    // If any of the pending operations failed, then we don't need to do this.
    if (s_nPendingError != NO_ERROR)
    {
        return s_nPendingError;
    }

    if (pDetour == nullptr)
    {
        return ERROR_INVALID_PARAMETER;
    }
    if (ppPointer == nullptr)
    {
        return ERROR_INVALID_HANDLE;
    }
    if (*ppPointer == nullptr)
    {
        error = ERROR_INVALID_HANDLE;
        s_nPendingError = error;
        s_ppPendingError = ppPointer;
        DETOUR_BREAK();
        return error;
    }

    DetourOperation* o{ new NOTHROW DetourOperation };
    if (o == nullptr)
    {
        error = ERROR_NOT_ENOUGH_MEMORY;
    fail:
        s_nPendingError = error;
        DETOUR_BREAK();
    stop:
        if (o != nullptr)
        {
            delete o;
            o = nullptr;
        }
        s_ppPendingError = ppPointer;
        return error;
    }


#ifdef DETOURS_IA64
    PPLABEL_DESCRIPTOR ppldTrampo{ reinterpret_cast<PPLABEL_DESCRIPTOR>(*ppPointer) };
    PPLABEL_DESCRIPTOR ppldDetour{ reinterpret_cast<PPLABEL_DESCRIPTOR>(pDetour) };
    PVOID pDetourGlobals{ nullptr };
    PVOID pTrampoGlobals{ nullptr };

    pDetour = reinterpret_cast<PBYTE>(DetourCodeFromPointer(ppldDetour, &pDetourGlobals));
    PDETOUR_TRAMPOLINE pTrampoline{ reinterpret_cast<PDETOUR_TRAMPOLINE>(DetourCodeFromPointer(ppldTrampo, &pTrampoGlobals)) };
    DETOUR_TRACE(("  ppldDetour=%p, code=%p [gp=%p]\n",
                  ppldDetour, pDetour, pDetourGlobals));
    DETOUR_TRACE(("  ppldTrampo=%p, code=%p [gp=%p]\n",
                  ppldTrampo, pTrampoline, pTrampoGlobals));


    DETOUR_TRACE(("\n"));
    DETOUR_TRACE(("detours:  &pldTrampoline  =%p\n",
                  &pTrampoline->pldTrampoline));
    DETOUR_TRACE(("detours:  &bMovlTargetGp  =%p [%p]\n",
                  &pTrampoline->bMovlTargetGp,
                  pTrampoline->bMovlTargetGp.GetMovlGp()));
    DETOUR_TRACE(("detours:  &rbCode         =%p [%p]\n",
                  &pTrampoline->rbCode,
                  (reinterpret_cast<DETOUR_IA64_BUNDLE&>(pTrampoline->rbCode)).GetBrlTarget()));
    DETOUR_TRACE(("detours:  &bBrlRemainEip  =%p [%p]\n",
                  &pTrampoline->bBrlRemainEip,
                  pTrampoline->bBrlRemainEip.GetBrlTarget()));
    DETOUR_TRACE(("detours:  &bMovlDetourGp  =%p [%p]\n",
                  &pTrampoline->bMovlDetourGp,
                  pTrampoline->bMovlDetourGp.GetMovlGp()));
    DETOUR_TRACE(("detours:  &bBrlDetourEip  =%p [%p]\n",
                  &pTrampoline->bCallDetour,
                  pTrampoline->bCallDetour.GetBrlTarget()));
    DETOUR_TRACE(("detours:  pldDetour       =%p [%p]\n",
                  pTrampoline->ppldDetour->EntryPoint,
                  pTrampoline->ppldDetour->GlobalPointer));
    DETOUR_TRACE(("detours:  pldTarget       =%p [%p]\n",
                  pTrampoline->ppldTarget->EntryPoint,
                  pTrampoline->ppldTarget->GlobalPointer));
    DETOUR_TRACE(("detours:  pbRemain        =%p\n",
                  pTrampoline->pbRemain));
    DETOUR_TRACE(("detours:  pbDetour        =%p\n",
                  pTrampoline->pbDetour));
    DETOUR_TRACE(("\n"));
#else // !DETOURS_IA64
    PDETOUR_TRAMPOLINE const pTrampoline{
        static_cast<PDETOUR_TRAMPOLINE>(DetourCodeFromPointer(*ppPointer, nullptr)) };
#ifdef _M_ARM64EC
    BOOL fTargetArm64Ec{ detour_is_ec_code(pTrampoline->rbCode) };
    BOOL fDetourArm64Ec{};
    pDetour = detour_skip_jmp_arm64ec(reinterpret_cast<PBYTE>(pDetour), nullptr, &fDetourArm64Ec);
    if ((fTargetArm64Ec) && (!fDetourArm64Ec))
    {
        error = ERROR_NOT_SUPPORTED;
        DETOUR_BREAK();
        goto fail;
    }
#else
    pDetour = DetourCodeFromPointer(pDetour, nullptr);
#endif
#endif // !DETOURS_IA64

    ////////////////////////////////////// Verify that Trampoline is in place.
    //
    const LONG cbTarget{ pTrampoline->cbRestore };
    PBYTE const pbTarget{ pTrampoline->pbRemain - cbTarget };
    if ((cbTarget == 0) || (static_cast<std::size_t>(cbTarget) > sizeof(pTrampoline->rbCode)))
    {
        error = ERROR_INVALID_BLOCK;
        if (s_fIgnoreTooSmall)
        {
            goto stop;
        }
        else
        {
            DETOUR_BREAK();
            goto fail;
        }
    }

    if (pTrampoline->pbDetour != pDetour)
    {
        error = ERROR_INVALID_BLOCK;
        if (s_fIgnoreTooSmall)
        {
            goto stop;
        }
        else
        {
            DETOUR_BREAK();
            goto fail;
        }
    }

    DWORD dwOld{ 0U };
    if (!VirtualProtect(pbTarget, cbTarget,
                        PAGE_EXECUTE_READWRITE, &dwOld))
    {
        error = GetLastError();
        DETOUR_BREAK();
        goto fail;
    }

    o->fIsRemove = TRUE;
#ifdef _M_ARM64EC
    o->fTargetArm64Ec = fTargetArm64Ec;
#endif
    o->ppbPointer = reinterpret_cast<PBYTE*>(ppPointer);
    o->pTrampoline = pTrampoline;
    o->pbTarget = pbTarget;
    o->dwPerm = dwOld;
    o->pNext = s_pPendingOperations;
    s_pPendingOperations = o;

    return NO_ERROR;
}

//////////////////////////////////////////////////////////////////////////////
//
// Helpers for manipulating page protection.
//

// For reference:
//   PAGE_NOACCESS          0x01
//   PAGE_READONLY          0x02
//   PAGE_READWRITE         0x04
//   PAGE_WRITECOPY         0x08
//   PAGE_EXECUTE           0x10
//   PAGE_EXECUTE_READ      0x20
//   PAGE_EXECUTE_READWRITE 0x40
//   PAGE_EXECUTE_WRITECOPY 0x80
//   PAGE_GUARD             ...
//   PAGE_NOCACHE           ...
//   PAGE_WRITECOMBINE      ...

#define DETOUR_PAGE_EXECUTE_ALL (PAGE_EXECUTE |           \
                                 PAGE_EXECUTE_READ |      \
                                 PAGE_EXECUTE_READWRITE | \
                                 PAGE_EXECUTE_WRITECOPY)

#define DETOUR_PAGE_NO_EXECUTE_ALL (PAGE_NOACCESS |  \
                                    PAGE_READONLY |  \
                                    PAGE_READWRITE | \
                                    PAGE_WRITECOPY)

#define DETOUR_PAGE_ATTRIBUTES (~(DETOUR_PAGE_EXECUTE_ALL | DETOUR_PAGE_NO_EXECUTE_ALL))

C_ASSERT((DETOUR_PAGE_NO_EXECUTE_ALL << 4) == DETOUR_PAGE_EXECUTE_ALL);

[[nodiscard]] static DWORD DetourPageProtectAdjustExecute(_In_ DWORD dwOldProtect,
                                            _In_ DWORD dwNewProtect)
//  Copy EXECUTE from dwOldProtect to dwNewProtect.
{
    const bool fOldExecute{ ((dwOldProtect & DETOUR_PAGE_EXECUTE_ALL) != 0U) };
    const bool fNewExecute{ ((dwNewProtect & DETOUR_PAGE_EXECUTE_ALL) != 0U) };

    if ((fOldExecute) && (!fNewExecute))
    {
        dwNewProtect = ((dwNewProtect & DETOUR_PAGE_NO_EXECUTE_ALL) << 4) | (dwNewProtect & DETOUR_PAGE_ATTRIBUTES);
    }
    else if ((!fOldExecute) && (fNewExecute))
    {
        dwNewProtect = ((dwNewProtect & DETOUR_PAGE_EXECUTE_ALL) >> 4) | (dwNewProtect & DETOUR_PAGE_ATTRIBUTES);
    }
    return dwNewProtect;
}

_Success_(return != FALSE)
    BOOL WINAPI DetourVirtualProtectSameExecuteEx(_In_ HANDLE hProcess,
                                                  _In_ PVOID pAddress,
                                                  _In_ SIZE_T nSize,
                                                  _In_ DWORD dwNewProtect,
                                                  _Out_ PDWORD pdwOldProtect)
// Some systems do not allow executability of a page to change. This function applies
// dwNewProtect to [pAddress, nSize), but preserving the previous executability.
// This function is meant to be a drop-in replacement for some uses of VirtualProtectEx.
// When "restoring" page protection, there is no need to use this function.
{
    MEMORY_BASIC_INFORMATION mbi{};

    // Query to get existing execute access.

    ZeroMemory(&mbi, sizeof(mbi));

    if (VirtualQueryEx(hProcess, pAddress, &mbi, sizeof(mbi)) == 0U)
    {
        return FALSE;
    }
    return VirtualProtectEx(hProcess, pAddress, nSize,
                            DetourPageProtectAdjustExecute(mbi.Protect, dwNewProtect),
                            pdwOldProtect);
}

_Success_(return != FALSE)
    BOOL WINAPI DetourVirtualProtectSameExecute(_In_ PVOID pAddress,
                                                _In_ SIZE_T nSize,
                                                _In_ DWORD dwNewProtect,
                                                _Out_ PDWORD pdwOldProtect)
{
    return DetourVirtualProtectSameExecuteEx(GetCurrentProcess(),
                                             pAddress, nSize, dwNewProtect, pdwOldProtect);
}

BOOL WINAPI DetourAreSameGuid(_In_ REFGUID left, _In_ REFGUID right)
{
    return (left.Data1 == right.Data1) &&
           (left.Data2 == right.Data2) &&
           (left.Data3 == right.Data3) &&
           (left.Data4[0] == right.Data4[0]) &&
           (left.Data4[1] == right.Data4[1]) &&
           (left.Data4[2] == right.Data4[2]) &&
           (left.Data4[3] == right.Data4[3]) &&
           (left.Data4[4] == right.Data4[4]) &&
           (left.Data4[5] == right.Data4[5]) &&
           (left.Data4[6] == right.Data4[6]) &&
           (left.Data4[7] == right.Data4[7]);
}

//  End of File
