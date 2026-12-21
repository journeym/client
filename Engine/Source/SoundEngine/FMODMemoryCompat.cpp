#include <cstddef>
#include <cstdint>

#include "Engine/Source/Storm/H/storm.h"

// The legacy FMOD C sources use these allocator entry points from C translation
// units. The x64 build links against the prebuilt FMOD 4.24.16 binary, which
// does not contain the private FMOD 4.09.07 memory-pool wrappers.
//
// Keep the C codec allocations in the same allocator domain as the callbacks
// registered by SoundEngine::Initialize: SMemAlloc / SMemReAlloc / SMemFree.
#if defined(_WIN64)
extern "C"
{
    void* FMOD_Memory_allocC(int len, const char*, const int)
    {
        if (len < 0)
        {
            return nullptr;
        }

        return SMemAlloc(static_cast<size_t>(len), "FMod", 0, SMEM_FLAG_ZEROMEMORY);
    }

    void* FMOD_Memory_callocC(int len, const char*, const int)
    {
        if (len < 0)
        {
            return nullptr;
        }

        return SMemAlloc(static_cast<size_t>(len), "FMod", 0, SMEM_FLAG_ZEROMEMORY);
    }

    void* FMOD_Memory_reallocC(void* ptr, int len, const char*, const int)
    {
        if (len < 0)
        {
            return nullptr;
        }

        return SMemReAlloc(ptr, static_cast<size_t>(len), "FMod", 0, 0);
    }

    void FMOD_Memory_freeC(void* ptr, const char*, const int)
    {
        if (ptr)
        {
            SMemFree(ptr, "FMod", 0, 0);
        }
    }
}
#endif
