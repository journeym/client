file(GLOB_RECURSE PRIVATE_SOURCES CONFIGURE_DEPENDS "*.cpp")

add_library(BlizzardCore STATIC
    ${PRIVATE_SOURCES}
)

target_include_directories(BlizzardCore
    PUBLIC
        ${CMAKE_SOURCE_DIR}
)

target_link_libraries(BlizzardCore
    PUBLIC
        blast
        lzma
        zlib
)

if(WIN32)
    target_link_libraries(BlizzardCore
        PUBLIC
            wininet
    )
endif()

target_include_directories(BlizzardCore
    PRIVATE
        ${CMAKE_SOURCE_DIR}/Engine/Source/SoundEngine/fmodex/lib/ogg_vorbis/ogg/include
        ${CMAKE_SOURCE_DIR}/Engine/Source/SoundEngine/fmodex/lib/ogg_vorbis/vorbis/include
)
if (CMAKE_SIZEOF_VOID_P EQUAL 8)
    # OggDecompress uses Vorbis independently of FMOD. On x64 FMOD is a DLL,
    # so keep OGG/Vorbis as a separate static dependency of BlizzardCore.
    set(OGG_VORBIS_DIR ${CMAKE_SOURCE_DIR}/Engine/Source/SoundEngine/fmodex/lib/ogg_vorbis)
    file(GLOB OGG_VORBIS_SOURCES CONFIGURE_DEPENDS
        "${OGG_VORBIS_DIR}/ogg/src/*.c"
        "${OGG_VORBIS_DIR}/vorbis/lib/*.c"
    )
    add_library(ogg_vorbis STATIC ${OGG_VORBIS_SOURCES})
    target_include_directories(ogg_vorbis
        PUBLIC ${OGG_VORBIS_DIR}/ogg/include ${OGG_VORBIS_DIR}/vorbis/include
        PRIVATE ${OGG_VORBIS_DIR}/vorbis/lib
    )
    target_link_libraries(BlizzardCore PRIVATE ogg_vorbis)
endif ()
