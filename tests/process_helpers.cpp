//////////////////////////////////////////////////////////////////////////////
//
//  Process Test Helpers (process_helpers.cpp of unittests.exe)
//
//  Microsoft Research Detours Package
//
//  Copyright (c) Microsoft Corporation.  All rights reserved.
//
#include "process_helpers.h"

[[nodiscard]] HRESULT GetProcessFileName(const HANDLE process, std::wstring& filename)
{
    filename.resize(MAX_PATH);

    DWORD size{ static_cast<DWORD>(filename.size()) + 1U };
    if (QueryFullProcessImageNameW(process, 0, &filename[0], &size))
    {
        filename.resize(size);
        return S_OK;
    }
    else
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }
}

[[nodiscard]] HRESULT CreateSuspendedCopy(TerminateOnScopeExit& wrapper)
{
    std::wstring location{};
    const auto hr{ GetProcessFileName(GetCurrentProcess(), location) };
    if (FAILED(hr))
    {
        return hr;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    if (!CreateProcessW(location.c_str(), nullptr, nullptr, nullptr, false, CREATE_SUSPENDED, nullptr, nullptr, &si, &wrapper.information))
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    return S_OK;
}