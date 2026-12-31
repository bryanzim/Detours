//////////////////////////////////////////////////////////////////////////////
//
//  Test Payload for Detours Module API tests (payload.h of unittests.exe)
//
//  Microsoft Research Detours Package
//
//  Copyright (c) Microsoft Corporation.  All rights reserved.
//
#pragma once
#ifdef _WIN32
#include <Windows.h>
#endif

#include "detours.h"

#include <cstddef>

// {85ECA590-6E6A-40FC-BA75-451D96A2A746}
static constexpr GUID TEST_PAYLOAD_GUID{
    0x85eca590U, 0x6e6aU, 0x40fcU, { 0xbaU, 0x75U, 0x45U, 0x1dU, 0x96U, 0xa2U, 0xa7U, 0x46U }
};

static constexpr std::size_t TEST_PAYLOAD_SIZE{ 32U };

struct CPrivateStuff
{
    DETOUR_SECTION_HEADER header{};
    DETOUR_SECTION_RECORD record{};
    CHAR szMessage[TEST_PAYLOAD_SIZE]{};
};
