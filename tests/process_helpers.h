//////////////////////////////////////////////////////
//
//  Process Test Helpers (process_helpers.h of unittests.exe)
//
//  Microsoft Research Detours Package
//
//  Copyright (c) Microsoft Corporation.  All rights reserved.
//
#pragma once

#ifdef _WIN32
#include <Windows.h>
#endif

#include <string>

struct TerminateOnScopeExit
{
    PROCESS_INFORMATION information{};

    explicit TerminateOnScopeExit() noexcept = default;
    TerminateOnScopeExit(const TerminateOnScopeExit&) = delete;
    TerminateOnScopeExit& operator=(const TerminateOnScopeExit&) = delete;

    ~TerminateOnScopeExit()
    {
        if (information.hThread)
        {
            TerminateThread(information.hThread, 0);
            CloseHandle(information.hThread);
        }

        if (information.hProcess)
        {
            TerminateProcess(information.hProcess, 0);
            CloseHandle(information.hProcess);
        }
    }
};

[[nodiscard]] HRESULT GetProcessFileName(const HANDLE process, std::wstring& filename);
[[nodiscard]] HRESULT CreateSuspendedCopy(TerminateOnScopeExit& wrapper);
