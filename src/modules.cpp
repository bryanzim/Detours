//////////////////////////////////////////////////////////////////////////////
//
//  Module Enumeration Functions (modules.cpp of detours.lib)
//
//  Microsoft Research Detours Package, Version 4.0.1
//
//  Copyright (c) Microsoft Corporation.  All rights reserved.
//
//  Module enumeration functions.
//

// #define DETOUR_DEBUG 1
#define DETOURS_INTERNAL
#include "detours.h"

#include <array>
#include <cstring>

#if DETOURS_VERSION != 0x4c0c1U // 0xMAJORcMINORcPATCH
#error detours.h version mismatch
#endif

#define CLR_DIRECTORY OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR]
#define IAT_DIRECTORY OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]

//////////////////////////////////////////////////////////////////////////////
//
const GUID DETOUR_EXE_RESTORE_GUID{
    0xbda26f34U, 0xbc82U, 0x4829U, { 0x9eU, 0x64U, 0x74U, 0x2cU, 0x4U, 0xc8U, 0x4fU, 0xa0U }
};

//////////////////////////////////////////////////////////////////////////////
//
PDETOUR_SYM_INFO DetourLoadImageHlp(VOID)
{
    static DETOUR_SYM_INFO symInfo;
    static PDETOUR_SYM_INFO pSymInfo{ nullptr };
    static BOOL failed{ false };

    if (failed)
    {
        return nullptr;
    }
    if (pSymInfo != nullptr)
    {
        return pSymInfo;
    }

    ZeroMemory(&symInfo, sizeof(symInfo));
    // Create a real handle to the process.
#if 0
    DuplicateHandle(GetCurrentProcess(),
                    GetCurrentProcess(),
                    GetCurrentProcess(),
                    &symInfo.hProcess,
                    0,
                    FALSE,
                    DUPLICATE_SAME_ACCESS);
#else
    symInfo.hProcess = GetCurrentProcess();
#endif

    symInfo.hDbgHelp = LoadLibraryExW(L"dbghelp.dll", nullptr, 0);
    if (symInfo.hDbgHelp == nullptr)
    {
    abort:
        failed = true;
        if (symInfo.hDbgHelp != nullptr)
        {
            FreeLibrary(symInfo.hDbgHelp);
        }
        symInfo.pfImagehlpApiVersionEx = nullptr;
        symInfo.pfSymInitialize = nullptr;
        symInfo.pfSymSetOptions = nullptr;
        symInfo.pfSymGetOptions = nullptr;
        symInfo.pfSymLoadModule64 = nullptr;
        symInfo.pfSymGetModuleInfo64 = nullptr;
        symInfo.pfSymFromName = nullptr;
        return nullptr;
    }

    symInfo.pfImagehlpApiVersionEx = reinterpret_cast<PF_ImagehlpApiVersionEx>(GetProcAddress(symInfo.hDbgHelp,
                                                                                              "ImagehlpApiVersionEx"));
    symInfo.pfSymInitialize = reinterpret_cast<PF_SymInitialize>(GetProcAddress(symInfo.hDbgHelp, "SymInitialize"));
    symInfo.pfSymSetOptions = reinterpret_cast<PF_SymSetOptions>(GetProcAddress(symInfo.hDbgHelp, "SymSetOptions"));
    symInfo.pfSymGetOptions = reinterpret_cast<PF_SymGetOptions>(GetProcAddress(symInfo.hDbgHelp, "SymGetOptions"));
    symInfo.pfSymLoadModule64 = reinterpret_cast<PF_SymLoadModule64>(GetProcAddress(symInfo.hDbgHelp, "SymLoadModule64"));
    symInfo.pfSymGetModuleInfo64 = reinterpret_cast<PF_SymGetModuleInfo64>(GetProcAddress(symInfo.hDbgHelp, "SymGetModuleInfo64"));
    symInfo.pfSymFromName = reinterpret_cast<PF_SymFromName>(GetProcAddress(symInfo.hDbgHelp, "SymFromName"));

    API_VERSION av{};
    ZeroMemory(&av, sizeof(av));
    av.MajorVersion = API_VERSION_NUMBER;

    if ((symInfo.pfImagehlpApiVersionEx == nullptr) ||
        (symInfo.pfSymInitialize == nullptr) ||
        (symInfo.pfSymLoadModule64 == nullptr) ||
        (symInfo.pfSymGetModuleInfo64 == nullptr) ||
        (symInfo.pfSymFromName == nullptr))
    {
        goto abort;
    }

    symInfo.pfImagehlpApiVersionEx(&av);
    if (av.MajorVersion < API_VERSION_NUMBER)
    {
        goto abort;
    }

    if (!symInfo.pfSymInitialize(symInfo.hProcess, nullptr, FALSE))
    {
        // We won't retry the initialize if it fails.
        goto abort;
    }

    if ((symInfo.pfSymGetOptions != nullptr) && (symInfo.pfSymSetOptions != nullptr))
    {
        DWORD dw{ symInfo.pfSymGetOptions() };

        dw &= ~(SYMOPT_CASE_INSENSITIVE |
                SYMOPT_UNDNAME |
                SYMOPT_DEFERRED_LOADS |
                0);
        dw |= (
#if defined(SYMOPT_EXACT_SYMBOLS)
            SYMOPT_EXACT_SYMBOLS |
#endif
#if defined(SYMOPT_NO_UNQUALIFIED_LOADS)
            SYMOPT_NO_UNQUALIFIED_LOADS |
#endif
            SYMOPT_DEFERRED_LOADS |
#if defined(SYMOPT_FAIL_CRITICAL_ERRORS)
            SYMOPT_FAIL_CRITICAL_ERRORS |
#endif
#if defined(SYMOPT_INCLUDE_32BIT_MODULES)
            SYMOPT_INCLUDE_32BIT_MODULES |
#endif
            0);
        symInfo.pfSymSetOptions(dw);
    }

    pSymInfo = &symInfo;
    return pSymInfo;
}

PVOID WINAPI DetourFindFunction(_In_ LPCSTR pszModule,
                                _In_ LPCSTR pszFunction)
{
    if (pszFunction == nullptr)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    /////////////////////////////////////////////// First, try GetProcAddress.
    //
#if defined(_MSC_VER) && !defined(__clang__)
#pragma prefast(suppress : 28752, "We don't do the unicode conversion for LoadLibraryExA.")
#endif
    HMODULE const hModule{ LoadLibraryExA(pszModule, nullptr, 0) };
    if (hModule == nullptr)
    {
        return nullptr;
    }

    PBYTE const pbCode{ reinterpret_cast<PBYTE>(GetProcAddress(hModule, pszFunction)) };
    if (pbCode)
    {
        return pbCode;
    }

    ////////////////////////////////////////////////////// Then try ImageHelp.
    //
    DETOUR_TRACE(("DetourFindFunction(%hs, %hs)\n", pszModule, pszFunction));
    PDETOUR_SYM_INFO const pSymInfo{ DetourLoadImageHlp() };
    if (pSymInfo == nullptr)
    {
        DETOUR_TRACE(("DetourLoadImageHlp failed: %lu\n",
                      GetLastError()));
        return nullptr;
    }

    if (pSymInfo->pfSymLoadModule64(pSymInfo->hProcess, nullptr,
                                    const_cast<PCHAR>(pszModule), nullptr,
                                    reinterpret_cast<DWORD64>(hModule), 0) == 0U)
    {
        if (ERROR_SUCCESS != GetLastError())
        {
            DETOUR_TRACE(("SymLoadModule64(%p) failed: %lu\n",
                          pSymInfo->hProcess, GetLastError()));
            return nullptr;
        }
    }

    HRESULT hrRet{};
    std::array<CHAR, 512> szFullName{};
    IMAGEHLP_MODULE64 modinfo{};
    ZeroMemory(&modinfo, sizeof(modinfo));
    modinfo.SizeOfStruct = sizeof(modinfo);
    if (!pSymInfo->pfSymGetModuleInfo64(pSymInfo->hProcess, reinterpret_cast<DWORD64>(hModule), &modinfo))
    {
        DETOUR_TRACE(("SymGetModuleInfo64(%p, %p) failed: %lu\n",
                      pSymInfo->hProcess, hModule, GetLastError()));
        return nullptr;
    }

    hrRet = StringCchCopyA(szFullName.data(), szFullName.size(), modinfo.ModuleName);
    if (FAILED(hrRet))
    {
        DETOUR_TRACE(("StringCchCopyA failed: %08lx\n", hrRet));
        return nullptr;
    }
    hrRet = StringCchCatA(szFullName.data(), szFullName.size(), "!");
    if (FAILED(hrRet))
    {
        DETOUR_TRACE(("StringCchCatA failed: %08lx\n", hrRet));
        return nullptr;
    }
    hrRet = StringCchCatA(szFullName.data(), szFullName.size(), pszFunction);
    if (FAILED(hrRet))
    {
        DETOUR_TRACE(("StringCchCatA failed: %08lx\n", hrRet));
        return nullptr;
    }

    struct CFullSymbol : SYMBOL_INFO
    {
        CHAR szRestOfName[512];
    } symbol;
    ZeroMemory(&symbol, sizeof(symbol));
    // symbol.ModBase = static_cast<ULONG64>(hModule);
    symbol.SizeOfStruct = sizeof(SYMBOL_INFO);
#ifdef DBHLPAPI
    symbol.MaxNameLen = sizeof(symbol.szRestOfName) / sizeof(symbol.szRestOfName[0]);
#else
    symbol.MaxNameLength = sizeof(symbol.szRestOfName) / sizeof(symbol.szRestOfName[0]);
#endif

    if (!pSymInfo->pfSymFromName(pSymInfo->hProcess, szFullName.data(), &symbol))
    {
        DETOUR_TRACE(("SymFromName(%hs) failed: %lu\n", szFullName.data(), GetLastError()));
        return nullptr;
    }

#if defined(DETOURS_IA64)
    // On the IA64, we get a raw code pointer from the symbol engine
    // and have to convert it to a wrapped [code pointer, global pointer].
    //
    PPLABEL_DESCRIPTOR pldEntry{ reinterpret_cast<PPLABEL_DESCRIPTOR>(DetourGetEntryPoint(hModule)) };
    PPLABEL_DESCRIPTOR pldSymbol{ new PLABEL_DESCRIPTOR };

    pldSymbol->EntryPoint = symbol.Address;
    pldSymbol->GlobalPointer = pldEntry->GlobalPointer;
    return reinterpret_cast<PBYTE>(pldSymbol);
#elif defined(DETOURS_ARM)
    // On the ARM, we get a raw code pointer, which we must convert into a
    // valied Thumb2 function pointer.
    return DETOURS_PBYTE_TO_PFUNC(symbol.Address);
#else
    return reinterpret_cast<PBYTE>(symbol.Address);
#endif
}

//////////////////////////////////////////////////// Module Image Functions.
//

HMODULE WINAPI DetourEnumerateModules(_In_opt_ HMODULE hModuleLast)
{
    PBYTE pbLast{ reinterpret_cast<PBYTE>(hModuleLast) + MM_ALLOCATION_GRANULARITY };

    MEMORY_BASIC_INFORMATION mbi{};
    ZeroMemory(&mbi, sizeof(mbi));

    // Find the next memory region that contains a mapped PE image.
    //
    for (;; pbLast = static_cast<PBYTE>(mbi.BaseAddress) + mbi.RegionSize)
    {
        if (VirtualQuery(pbLast, &mbi, sizeof(mbi)) <= 0)
        {
            break;
        }

        // Skip uncommitted regions and guard pages.
        //
        if ((mbi.State != MEM_COMMIT) ||
            ((mbi.Protect & 0xffU) == PAGE_NOACCESS) ||
            (mbi.Protect & PAGE_GUARD))
        {
            continue;
        }

        __try
        {
            PIMAGE_DOS_HEADER const pDosHeader{ reinterpret_cast<PIMAGE_DOS_HEADER>(pbLast) };
            if ((pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) ||
                (static_cast<DWORD>(pDosHeader->e_lfanew) > mbi.RegionSize) ||
                (static_cast<DWORD>(pDosHeader->e_lfanew) < sizeof(*pDosHeader)))
            {
                continue;
            }

            PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                              pDosHeader->e_lfanew) };
            if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
            {
                continue;
            }

            SetLastError(NO_ERROR);
            return reinterpret_cast<HMODULE>(pDosHeader);
        }
#if defined(_MSC_VER) && !defined(__clang__)
#pragma prefast(suppress : 28940, "A bad pointer means this probably isn't a PE header.")
#endif
        __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
        {
            continue;
        }
    }
    return nullptr;
}

PVOID WINAPI DetourGetEntryPoint(_In_opt_ HMODULE hModule)
{
    PIMAGE_DOS_HEADER pDosHeader{ reinterpret_cast<PIMAGE_DOS_HEADER>(hModule) };
    if (hModule == nullptr)
    {
        pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(GetModuleHandleW(nullptr));
    }

    __try
    {
#pragma warning(suppress : 6011) // GetModuleHandleW(NULL) never returns NULL.
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return nullptr;
        }

        PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                          pDosHeader->e_lfanew) };
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
        {
            SetLastError(ERROR_INVALID_EXE_SIGNATURE);
            return nullptr;
        }
        if (pNtHeader->FileHeader.SizeOfOptionalHeader == 0U)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return nullptr;
        }

        PDETOUR_CLR_HEADER pClrHeader{ nullptr };
        if (pNtHeader->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        {
            if (((reinterpret_cast<PIMAGE_NT_HEADERS32>(pNtHeader))->CLR_DIRECTORY.VirtualAddress != 0U) &&
                ((reinterpret_cast<PIMAGE_NT_HEADERS32>(pNtHeader))->CLR_DIRECTORY.Size != 0U))
            {
                pClrHeader = reinterpret_cast<PDETOUR_CLR_HEADER>((reinterpret_cast<PBYTE>(pDosHeader)) + (reinterpret_cast<PIMAGE_NT_HEADERS32>(pNtHeader))->CLR_DIRECTORY.VirtualAddress);
            }
        }
        else if (pNtHeader->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        {
            if (((reinterpret_cast<PIMAGE_NT_HEADERS64>(pNtHeader))->CLR_DIRECTORY.VirtualAddress != 0U) &&
                ((reinterpret_cast<PIMAGE_NT_HEADERS64>(pNtHeader))->CLR_DIRECTORY.Size != 0U))
            {
                pClrHeader = reinterpret_cast<PDETOUR_CLR_HEADER>((reinterpret_cast<PBYTE>(pDosHeader)) + (reinterpret_cast<PIMAGE_NT_HEADERS64>(pNtHeader))->CLR_DIRECTORY.VirtualAddress);
            }
        }

        if (pClrHeader != nullptr)
        {
            // For MSIL assemblies, we want to use the _Cor entry points.

            HMODULE const hClr{ GetModuleHandleW(L"MSCOREE.DLL") };
            if (hClr == nullptr)
            {
                return nullptr;
            }

            SetLastError(NO_ERROR);
            return reinterpret_cast<PVOID>(GetProcAddress(hClr, "_CorExeMain"));
        }

        SetLastError(NO_ERROR);

        // Pure resource DLLs have neither an entry point nor CLR information
        // so handle them by returning NULL (LastError is NO_ERROR)
        if (pNtHeader->OptionalHeader.AddressOfEntryPoint == 0U)
        {
            return nullptr;
        }

        return (reinterpret_cast<PBYTE>(pDosHeader)) +
               pNtHeader->OptionalHeader.AddressOfEntryPoint;
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_EXE_MARKED_INVALID);
        return nullptr;
    }
}

ULONG WINAPI DetourGetModuleSize(_In_opt_ HMODULE hModule)
{
    PIMAGE_DOS_HEADER pDosHeader{ reinterpret_cast<PIMAGE_DOS_HEADER>(hModule) };
    if (hModule == nullptr)
    {
        pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(GetModuleHandleW(nullptr));
    }

    __try
    {
#pragma warning(suppress : 6011) // GetModuleHandleW(NULL) never returns NULL.
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return 0U;
        }

        PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                          pDosHeader->e_lfanew) };
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
        {
            SetLastError(ERROR_INVALID_EXE_SIGNATURE);
            return 0U;
        }
        if (pNtHeader->FileHeader.SizeOfOptionalHeader == 0U)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return 0U;
        }
        SetLastError(NO_ERROR);

        return (pNtHeader->OptionalHeader.SizeOfImage);
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_EXE_MARKED_INVALID);
        return 0U;
    }
}

HMODULE WINAPI DetourGetContainingModule(_In_ PVOID pvAddr)
{
    MEMORY_BASIC_INFORMATION mbi{};
    ZeroMemory(&mbi, sizeof(mbi));

    __try
    {
        if (VirtualQuery(pvAddr, &mbi, sizeof(mbi)) <= 0)
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return nullptr;
        }

        // Skip uncommitted regions and guard pages.
        //
        if ((mbi.State != MEM_COMMIT) ||
            ((mbi.Protect & 0xffU) == PAGE_NOACCESS) ||
            (mbi.Protect & PAGE_GUARD))
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return nullptr;
        }

        PIMAGE_DOS_HEADER const pDosHeader{ static_cast<PIMAGE_DOS_HEADER>(mbi.AllocationBase) };
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return nullptr;
        }

        PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                          pDosHeader->e_lfanew) };
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
        {
            SetLastError(ERROR_INVALID_EXE_SIGNATURE);
            return nullptr;
        }
        if (pNtHeader->FileHeader.SizeOfOptionalHeader == 0U)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return nullptr;
        }
        SetLastError(NO_ERROR);

        return reinterpret_cast<HMODULE>(pDosHeader);
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_INVALID_EXE_SIGNATURE);
        return nullptr;
    }
}


[[nodiscard]] static inline PBYTE RvaAdjust(_Pre_notnull_ PIMAGE_DOS_HEADER pDosHeader, _In_ DWORD raddr) noexcept
{
    if (raddr != 0U)
    {
        return (reinterpret_cast<PBYTE>(pDosHeader)) + raddr;
    }
    return nullptr;
}

BOOL WINAPI DetourEnumerateExports(_In_ HMODULE hModule,
                                   _In_opt_ PVOID pContext,
                                   _In_ PF_DETOUR_ENUMERATE_EXPORT_CALLBACK pfExport)
{
    if (pfExport == nullptr)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    PIMAGE_DOS_HEADER pDosHeader{ reinterpret_cast<PIMAGE_DOS_HEADER>(hModule) };
    if (hModule == nullptr)
    {
        pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(GetModuleHandleW(nullptr));
    }

    __try
    {
#pragma warning(suppress : 6011) // GetModuleHandleW(NULL) never returns NULL.
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return FALSE;
        }

        PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                          pDosHeader->e_lfanew) };
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
        {
            SetLastError(ERROR_INVALID_EXE_SIGNATURE);
            return FALSE;
        }
        if (pNtHeader->FileHeader.SizeOfOptionalHeader == 0U)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return FALSE;
        }

        PIMAGE_EXPORT_DIRECTORY const pExportDir{ reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(RvaAdjust(pDosHeader,
                                                                                                 pNtHeader->OptionalHeader
                                                                                                     .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                                                                                                     .VirtualAddress)) };

        if (pExportDir == nullptr)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return FALSE;
        }

        PBYTE const pExportDirEnd{ reinterpret_cast<PBYTE>(pExportDir) + pNtHeader->OptionalHeader
                                                                        .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                                                                        .Size };
        PDWORD const pdwFunctions{ reinterpret_cast<PDWORD>(RvaAdjust(pDosHeader, pExportDir->AddressOfFunctions)) };
        PDWORD const pdwNames{ reinterpret_cast<PDWORD>(RvaAdjust(pDosHeader, pExportDir->AddressOfNames)) };
        PWORD const pwOrdinals{ reinterpret_cast<PWORD>(RvaAdjust(pDosHeader, pExportDir->AddressOfNameOrdinals)) };

        for (DWORD nFunc{ 0U }; nFunc < pExportDir->NumberOfFunctions; ++nFunc)
        {
            PBYTE pbCode{ (pdwFunctions != nullptr)
                               ? RvaAdjust(pDosHeader, pdwFunctions[nFunc])
                               : nullptr };
            PCHAR pszName{ nullptr };

            // if the pointer is in the export region, then it is a forwarder.
            if ((pbCode > reinterpret_cast<PBYTE>(pExportDir)) && (pbCode < pExportDirEnd))
            {
                pbCode = nullptr;
            }

            for (DWORD n{ 0U }; n < pExportDir->NumberOfNames; ++n)
            {
                if (pwOrdinals[n] == nFunc)
                {
                    pszName = (pdwNames != nullptr)
                                  ? reinterpret_cast<PCHAR>(RvaAdjust(pDosHeader, pdwNames[n]))
                                  : nullptr;
                    break;
                }
            }
            const ULONG nOrdinal{ pExportDir->Base + nFunc };

            if (!pfExport(pContext, nOrdinal, pszName, pbCode))
            {
                break;
            }
        }
        SetLastError(NO_ERROR);
        return TRUE;
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_EXE_MARKED_INVALID);
        return FALSE;
    }
}

BOOL WINAPI DetourEnumerateImportsEx(_In_opt_ HMODULE hModule,
                                     _In_opt_ PVOID pContext,
                                     _In_opt_ PF_DETOUR_IMPORT_FILE_CALLBACK pfImportFile,
                                     _In_opt_ PF_DETOUR_IMPORT_FUNC_CALLBACK_EX pfImportFunc)
{
    PIMAGE_DOS_HEADER pDosHeader{ reinterpret_cast<PIMAGE_DOS_HEADER>(hModule) };
    if (hModule == nullptr)
    {
        pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(GetModuleHandleW(nullptr));
    }

    __try
    {
#pragma warning(suppress : 6011) // GetModuleHandleW(NULL) never returns NULL.
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return FALSE;
        }

        PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                          pDosHeader->e_lfanew) };
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
        {
            SetLastError(ERROR_INVALID_EXE_SIGNATURE);
            return FALSE;
        }
        if (pNtHeader->FileHeader.SizeOfOptionalHeader == 0U)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return FALSE;
        }

        PIMAGE_IMPORT_DESCRIPTOR iidp{ reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(RvaAdjust(pDosHeader,
                                                                                             pNtHeader->OptionalHeader
                                                                                                 .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
                                                                                                 .VirtualAddress)) };

        if (iidp == nullptr)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return FALSE;
        }

        for (; iidp->OriginalFirstThunk != 0U; ++iidp)
        {

            PCSTR const pszName{ reinterpret_cast<PCHAR>(RvaAdjust(pDosHeader, iidp->Name)) };
            if (pszName == nullptr)
            {
                SetLastError(ERROR_EXE_MARKED_INVALID);
                return FALSE;
            }

            PIMAGE_THUNK_DATA const pThunks{ reinterpret_cast<PIMAGE_THUNK_DATA>(RvaAdjust(pDosHeader, iidp->OriginalFirstThunk)) };
            PVOID* pAddrs{ reinterpret_cast<PVOID*>(RvaAdjust(pDosHeader, iidp->FirstThunk)) };

            HMODULE const hFile{ DetourGetContainingModule(pAddrs[0]) };

            if (pfImportFile != nullptr)
            {
                if (!pfImportFile(pContext, hFile, pszName))
                {
                    break;
                }
            }

            DWORD nNames{ 0U };
            if (pThunks)
            {
                for (; pThunks[nNames].u1.Ordinal; ++nNames)
                {
                    DWORD nOrdinal{ 0U };
                    PCSTR pszFunc{ nullptr };

                    if (IMAGE_SNAP_BY_ORDINAL(pThunks[nNames].u1.Ordinal))
                    {
                        nOrdinal = static_cast<DWORD>(IMAGE_ORDINAL(pThunks[nNames].u1.Ordinal));
                    }
                    else
                    {
                        pszFunc = reinterpret_cast<PCSTR>(RvaAdjust(pDosHeader,
                                                                    static_cast<DWORD>(pThunks[nNames].u1.AddressOfData) + 2));
                    }

                    if (pfImportFunc != nullptr)
                    {
                        if (!pfImportFunc(pContext,
                                          nOrdinal,
                                          pszFunc,
                                          &pAddrs[nNames]))
                        {
                            break;
                        }
                    }
                }
                if (pfImportFunc != nullptr)
                {
                    pfImportFunc(pContext, 0, nullptr, nullptr);
                }
            }
        }
        if (pfImportFile != nullptr)
        {
            pfImportFile(pContext, nullptr, nullptr);
        }
        SetLastError(NO_ERROR);
        return TRUE;
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_EXE_MARKED_INVALID);
        return FALSE;
    }
}

// Context for DetourEnumerateImportsThunk, which adapts "regular" callbacks for use with "Ex".
struct _DETOUR_ENUMERATE_IMPORTS_THUNK_CONTEXT
{
    PVOID pContext{};
    PF_DETOUR_IMPORT_FILE_CALLBACK pfImportFile{};
    PF_DETOUR_IMPORT_FUNC_CALLBACK pfImportFunc{};
};

// Callback for DetourEnumerateImportsEx that adapts DetourEnumerateImportsEx
// for use with a DetourEnumerateImports callback -- derefence the IAT and pass the value on.

static BOOL
    CALLBACK
    DetourEnumerateImportsThunk(_In_ PVOID VoidContext,
                                _In_ DWORD nOrdinal,
                                _In_opt_ PCSTR pszFunc,
                                _In_opt_ PVOID* ppvFunc)
{
    const _DETOUR_ENUMERATE_IMPORTS_THUNK_CONTEXT* const
        pContext{ static_cast<_DETOUR_ENUMERATE_IMPORTS_THUNK_CONTEXT*>(VoidContext) };
    return pContext->pfImportFunc(pContext->pContext, nOrdinal, pszFunc, ppvFunc ? *ppvFunc : nullptr);
}

static BOOL
    CALLBACK
    DetourEnumerateImportsFile(_In_ PVOID VoidContext,
                               _In_opt_ HMODULE hModule,
                               _In_opt_ LPCSTR pszFile)
{
    const _DETOUR_ENUMERATE_IMPORTS_THUNK_CONTEXT* const
        pContext{ static_cast<_DETOUR_ENUMERATE_IMPORTS_THUNK_CONTEXT*>(VoidContext) };
    return pContext->pfImportFile(pContext->pContext, hModule, pszFile);
}


BOOL WINAPI DetourEnumerateImports(_In_opt_ HMODULE hModule,
                                   _In_opt_ PVOID pContext,
                                   _In_opt_ PF_DETOUR_IMPORT_FILE_CALLBACK pfImportFile,
                                   _In_opt_ PF_DETOUR_IMPORT_FUNC_CALLBACK pfImportFunc)
{
    if ((pfImportFile == nullptr) || (pfImportFunc == nullptr))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    _DETOUR_ENUMERATE_IMPORTS_THUNK_CONTEXT context{ pContext, pfImportFile, pfImportFunc };
    return DetourEnumerateImportsEx(hModule,
                                    &context,
                                    &DetourEnumerateImportsFile,
                                    &DetourEnumerateImportsThunk);
}

[[nodiscard]] static PDETOUR_LOADED_BINARY WINAPI GetPayloadSectionFromModule(HMODULE hModule)
{
    PIMAGE_DOS_HEADER pDosHeader{ reinterpret_cast<PIMAGE_DOS_HEADER>(hModule) };
    if (hModule == nullptr)
    {
        pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(GetModuleHandleW(nullptr));
    }

    __try
    {
#pragma warning(suppress : 6011) // GetModuleHandleW(NULL) never returns NULL.
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            SetLastError(ERROR_BAD_EXE_FORMAT);
            return nullptr;
        }

        PIMAGE_NT_HEADERS const pNtHeader{ reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) +
                                                                          pDosHeader->e_lfanew) };
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
        {
            SetLastError(ERROR_INVALID_EXE_SIGNATURE);
            return nullptr;
        }
        if (pNtHeader->FileHeader.SizeOfOptionalHeader == 0U)
        {
            SetLastError(ERROR_EXE_MARKED_INVALID);
            return nullptr;
        }

        PIMAGE_SECTION_HEADER const pSectionHeaders{ reinterpret_cast<PIMAGE_SECTION_HEADER>(reinterpret_cast<PBYTE>(pNtHeader) + sizeof(pNtHeader->Signature) + sizeof(pNtHeader->FileHeader) + pNtHeader->FileHeader.SizeOfOptionalHeader) };

        for (DWORD n{ 0U }; n < pNtHeader->FileHeader.NumberOfSections; ++n)
        {
            if (std::strcmp(reinterpret_cast<PCHAR>(pSectionHeaders[n].Name), ".detour") == 0)
            {
                if ((pSectionHeaders[n].VirtualAddress == 0U) ||
                    (pSectionHeaders[n].SizeOfRawData == 0U))
                {

                    break;
                }

                PBYTE const pbData{ reinterpret_cast<PBYTE>(pDosHeader) + pSectionHeaders[n].VirtualAddress };
                DETOUR_SECTION_HEADER* pHeader{ reinterpret_cast<DETOUR_SECTION_HEADER*>(pbData) };
                if ((pHeader->cbHeaderSize < sizeof(DETOUR_SECTION_HEADER)) ||
                    (pHeader->nSignature != DETOUR_SECTION_HEADER_SIGNATURE))
                {

                    break;
                }

                if (pHeader->nDataOffset == 0U)
                {
                    pHeader->nDataOffset = pHeader->cbHeaderSize;
                }
                SetLastError(NO_ERROR);
                return reinterpret_cast<PBYTE>(pHeader);
            }
        }
        SetLastError(ERROR_EXE_MARKED_INVALID);
        return nullptr;
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_EXE_MARKED_INVALID);
        return nullptr;
    }
}

DWORD WINAPI DetourGetSizeOfPayloads(_In_opt_ HMODULE hModule)
{
    PDETOUR_LOADED_BINARY const pBinary{ GetPayloadSectionFromModule(hModule) };
    if (pBinary == nullptr)
    {
        // Error set by GetPayloadSectionFromModule.
        return 0U;
    }

    __try
    {
        DETOUR_SECTION_HEADER* pHeader{ static_cast<DETOUR_SECTION_HEADER*>(pBinary) };
        if ((pHeader->cbHeaderSize < sizeof(DETOUR_SECTION_HEADER)) ||
            (pHeader->nSignature != DETOUR_SECTION_HEADER_SIGNATURE))
        {

            SetLastError(ERROR_INVALID_HANDLE);
            return 0U;
        }
        SetLastError(NO_ERROR);
        return pHeader->cbDataSize;
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return 0U;
    }
}

_Writable_bytes_(*pcbData)
    _Readable_bytes_(*pcbData)
        _Success_(return != nullptr)
            PVOID WINAPI DetourFindPayload(_In_opt_ HMODULE hModule,
                                           _In_ REFGUID rguid,
                                           _Out_opt_ DWORD* pcbData)
{
    PBYTE pbData{ nullptr };
    if (pcbData)
    {
        *pcbData = 0U;
    }

    PDETOUR_LOADED_BINARY const pBinary{ GetPayloadSectionFromModule(hModule) };
    if (pBinary == nullptr)
    {
        // Error set by GetPayloadSectionFromModule.
        return nullptr;
    }

    __try
    {
        DETOUR_SECTION_HEADER* pHeader{ static_cast<DETOUR_SECTION_HEADER*>(pBinary) };
        if ((pHeader->cbHeaderSize < sizeof(DETOUR_SECTION_HEADER)) ||
            (pHeader->nSignature != DETOUR_SECTION_HEADER_SIGNATURE))
        {

            SetLastError(ERROR_INVALID_EXE_SIGNATURE);
            return nullptr;
        }

        PBYTE const pbBeg{ (reinterpret_cast<PBYTE>(pHeader)) + pHeader->nDataOffset };
        PBYTE const pbEnd{ (reinterpret_cast<PBYTE>(pHeader)) + pHeader->cbDataSize };

        for (pbData = pbBeg; pbData < pbEnd;)
        {
            DETOUR_SECTION_RECORD* pSection{ reinterpret_cast<DETOUR_SECTION_RECORD*>(pbData) };

            if (DetourAreSameGuid(pSection->guid, rguid))
            {
                if (pcbData)
                {
                    *pcbData = pSection->cbBytes - sizeof(*pSection);
                }
                SetLastError(NO_ERROR);
                return reinterpret_cast<PBYTE>(pSection + 1);
            }

            pbData = reinterpret_cast<PBYTE>(pSection) + pSection->cbBytes;
        }
        SetLastError(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return nullptr;
    }
}

_Writable_bytes_(*pcbData)
    _Readable_bytes_(*pcbData)
        _Success_(return != nullptr)
            PVOID WINAPI DetourFindPayloadEx(_In_ REFGUID rguid,
                                             _Out_opt_ DWORD* pcbData)
{
    for (HMODULE hMod{ nullptr }; (hMod = DetourEnumerateModules(hMod)) != nullptr;)
    {
        PVOID pvData{};

        pvData = DetourFindPayload(hMod, rguid, pcbData);
        if (pvData != nullptr)
        {
            return pvData;
        }
    }
    SetLastError(ERROR_MOD_NOT_FOUND);
    return nullptr;
}

BOOL WINAPI DetourFreePayload(_In_ PVOID pvData)
{
    BOOL fSucceeded{ FALSE };

    // If you have any doubts about the following code, please refer to the comments in DetourCopyPayloadToProcess.
    HMODULE hModule{ DetourGetContainingModule(pvData) };
    DETOUR_ASSERT(hModule != nullptr);
    if (hModule != nullptr)
    {
        fSucceeded = VirtualFree(hModule, 0, MEM_RELEASE);
        DETOUR_ASSERT(fSucceeded);
        if (fSucceeded)
        {
            hModule = nullptr;
        }
    }

    return fSucceeded;
}

BOOL WINAPI DetourRestoreAfterWithEx(_In_reads_bytes_(cbData) PVOID pvData,
                                     _In_ DWORD cbData)
{
    PDETOUR_EXE_RESTORE pder{ static_cast<PDETOUR_EXE_RESTORE>(pvData) };

    if ((pder->cb != sizeof(*pder)) || (pder->cb > cbData))
    {
        SetLastError(ERROR_BAD_EXE_FORMAT);
        return FALSE;
    }

    DWORD dwPermIdh{ ~0U };
    DWORD dwPermInh{ ~0U };
    DWORD dwPermClr{ ~0U };
    DWORD dwIgnore{};
    BOOL fSucceeded{ FALSE };
    BOOL fUpdated32To64{ FALSE };

    if ((pder->pclr != nullptr) && (pder->clr.Flags != (reinterpret_cast<PDETOUR_CLR_HEADER>(pder->pclr))->Flags))
    {
        // If we had to promote the 32/64-bit agnostic IL to 64-bit, we can't restore
        // that.
        fUpdated32To64 = TRUE;
    }

    if (DetourVirtualProtectSameExecute(pder->pidh, pder->cbidh,
                                        PAGE_EXECUTE_READWRITE, &dwPermIdh))
    {
        if (DetourVirtualProtectSameExecute(pder->pinh, pder->cbinh,
                                            PAGE_EXECUTE_READWRITE, &dwPermInh))
        {

            CopyMemory(pder->pidh, &pder->idh, pder->cbidh);
            CopyMemory(pder->pinh, &pder->inh, pder->cbinh);

            if ((pder->pclr != nullptr) && (!fUpdated32To64))
            {
                if (DetourVirtualProtectSameExecute(pder->pclr, pder->cbclr,
                                                    PAGE_EXECUTE_READWRITE, &dwPermClr))
                {
                    CopyMemory(pder->pclr, &pder->clr, pder->cbclr);
                    VirtualProtect(pder->pclr, pder->cbclr, dwPermClr, &dwIgnore);
                    fSucceeded = TRUE;
                }
            }
            else
            {
                fSucceeded = TRUE;
            }
            VirtualProtect(pder->pinh, pder->cbinh, dwPermInh, &dwIgnore);
        }
        VirtualProtect(pder->pidh, pder->cbidh, dwPermIdh, &dwIgnore);
    }
    // Delete the payload after successful recovery to prevent repeated restore
    if (fSucceeded)
    {
        DetourFreePayload(pder);
        pder = nullptr;
    }
    return fSucceeded;
}

BOOL WINAPI DetourRestoreAfterWith()
{
    PVOID pvData{};
    DWORD cbData{};

    pvData = DetourFindPayloadEx(DETOUR_EXE_RESTORE_GUID, &cbData);

    if ((pvData != nullptr) && (cbData != 0U))
    {
        return DetourRestoreAfterWithEx(pvData, cbData);
    }
    SetLastError(ERROR_MOD_NOT_FOUND);
    return FALSE;
}

//  End of File
