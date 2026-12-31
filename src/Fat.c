#include <mach-o/fat.h>
#include <stdbool.h>
#include <sys/param.h>

#include "Fat.h"
#include "MachO.h"
#include "MachOByteOrder.h"

#include "FileStream.h"
#include "MemoryStream.h"
#include "MemorySubstream.h"

int fat_read_at_offset(Fat *fat, uint64_t offset, size_t size, void *outBuf)
{
    return memory_stream_read(fat->stream, offset, size, outBuf);
}

int fat_write_at_offset(Fat *fat, uint64_t offset, size_t size, const void *inBuf)
{
    return memory_stream_write(fat->stream, offset, size, inBuf);
}

MemoryStream *fat_get_stream(Fat *fat)
{
    return fat->stream;
}

int fat_parse_slices(Fat *fat)
{
    // Get size of file
    size_t fileSize = memory_stream_get_size(fat->stream);
    if (fileSize == MEMORY_STREAM_SIZE_INVALID) {
        return -1;
    }

    if (memory_stream_get_size(fat->headerStream) >= 0) {
        struct fat_header fatHeader;
        memory_stream_read(fat->headerStream, 0, sizeof(fatHeader), &fatHeader);
        FAT_HEADER_APPLY_BYTE_ORDER(&fatHeader, BIG_TO_HOST_APPLIER);

        fat->slicesCount = fatHeader.nfat_arch;
        fat->slices = malloc(sizeof(MachO *) * fat->slicesCount);
        memset(fat->slices, 0, sizeof(MachO *) * fat->slicesCount);

        for (uint32_t i = 0; i < fatHeader.nfat_arch; i++)  {
            struct fat_arch_64 arch64 = {0};
            if (fatHeader.magic == FAT_MAGIC_64) {
                // Read the arch descriptor
                fat_read_at_offset(fat, sizeof(struct fat_header) + i * sizeof(arch64), sizeof(arch64), &arch64);
                FAT_ARCH_64_APPLY_BYTE_ORDER(&arch64, BIG_TO_HOST_APPLIER);
            }
            else {
                // Read the fat arch structure
                struct fat_arch arch = {0};
                fat_read_at_offset(fat, sizeof(struct fat_header) + i * sizeof(arch), sizeof(arch), &arch);
                FAT_ARCH_APPLY_BYTE_ORDER(&arch, BIG_TO_HOST_APPLIER);

                // Convert fat_arch to fat_arch_64
                arch64 = (struct fat_arch_64){
                    .cputype = arch.cputype,
                    .cpusubtype = arch.cpusubtype,
                    .offset = (uint64_t)arch.offset,
                    .size = (uint64_t)arch.size,
                    .align = arch.align,
                    .reserved = 0,
                };
            }

            MemoryStream *machOStream = memory_stream_create_substream(fat->stream, arch64.offset, arch64.size);
            if (machOStream) {
                MachO *machoSlice = macho_init_from_fat_substream(fat, &arch64, machOStream);
                if (!machoSlice) return -1;
                fat->slices[i] = machoSlice;
            }
        }
    }
    else {
        fat->slicesCount = 1;
        fat->slices = malloc(sizeof(MachO) * fat->slicesCount);
        memset(fat->slices, 0, sizeof(MachO) * fat->slicesCount);

        MemoryStream *machOStream = memory_stream_create_substream(fat->headerStream, 0, fileSize);

        struct mach_header machHeader;
        memory_stream_read(machOStream, 0, sizeof(machHeader), &machHeader);
        MACH_HEADER_APPLY_BYTE_ORDER(&machHeader, LITTLE_TO_HOST_APPLIER);

        MachO *singleSlice = macho_init_from_memory_stream(machOStream);
        memory_stream_release(machOStream);
        if (!singleSlice) return -1;
        fat->slices[0] = singleSlice;
    }

    return 0;
}

void fat_enumerate_slices(Fat *fat, void (^enumBlock)(MachO *macho, bool *stop))
{
    for (uint32_t i = 0; i < fat->slicesCount; i++) {
        MachO *curMacho = fat->slices[i];
        bool stop = false;
        enumBlock(curMacho, &stop);
        if (stop) break;
    }
}

MachO *fat_find_slice(Fat *fat, cpu_type_t cputype, cpu_subtype_t cpusubtype)
{
    for (uint32_t i = 0; i < fat->slicesCount; i++) {
        MachO *curMacho = fat->slices[i];
        if (curMacho) {
            if (curMacho->machHeader.cputype == cputype && curMacho->machHeader.cpusubtype == cpusubtype) {
                return curMacho;
            }
        }
    }
    return NULL;
}

MachO *fat_get_single_slice(Fat *fat)
{
    if (fat->slicesCount == 1) {
        return fat->slices[0];
    }
    return NULL;
}

void fat_free(Fat *fat)
{
    if (fat->slices != NULL) {
        for (int i = 0; i < fat->slicesCount; i++) {
            if (fat->slices[i]) {
                macho_free(fat->slices[i]);
            }
        }
        free(fat->slices);
    }
    if (fat->stream) memory_stream_release(fat->stream);
    free(fat);
}


int fat_will_change_size(void *owner, struct s_MemoryStream *stream, size_t sizeDelta)
{
    return 0;
}

void fat_did_change_size(void *owner, struct s_MemoryStream *stream, size_t sizeDelta)
{
    Fat *fat = (Fat *)owner;
    if (!fat->headerStream) return;

    struct fat_header fatHeader;
    if (memory_stream_read(fat->headerStream, 0, sizeof(fatHeader), &fatHeader) != 0) return;
    FAT_HEADER_APPLY_BYTE_ORDER(&fatHeader, BIG_TO_HOST_APPLIER);

    for (int i = 0; i < fat->slicesCount; i++) {
        MachO *sliceMachO = fat->slices[i];
        MemoryStream *sliceMachOStream = macho_get_stream(sliceMachO);

        uint64_t sliceOffset = 0;
        size_t sliceSize = 0;
        memory_substream_get_bounds(sliceMachOStream, &sliceOffset, &sliceSize);

        // Update fat header based on updated substream ranges
        if (fatHeader.magic == FAT_MAGIC_64) {
            struct fat_arch_64 archDescriptor;
            uint64_t archDescriptorOff = sizeof(fatHeader) + sizeof(archDescriptor) * i;
            memory_stream_read(fat->headerStream, archDescriptorOff, sizeof(archDescriptor), &archDescriptor);
            FAT_ARCH_64_APPLY_BYTE_ORDER(&archDescriptor, BIG_TO_HOST_APPLIER);
            archDescriptor.offset = sliceOffset;
            archDescriptor.size = sliceSize;
            FAT_ARCH_64_APPLY_BYTE_ORDER(&archDescriptor, HOST_TO_BIG_APPLIER);
            memory_stream_write(fat->headerStream, archDescriptorOff, sizeof(archDescriptor), &archDescriptor);
        }
        else if (fatHeader.magic == FAT_MAGIC) {
            struct fat_arch archDescriptor;
            uint64_t archDescriptorOff = sizeof(fatHeader) + sizeof(archDescriptor) * i;
            memory_stream_read(fat->headerStream, archDescriptorOff, sizeof(archDescriptor), &archDescriptor);
            FAT_ARCH_APPLY_BYTE_ORDER(&archDescriptor, BIG_TO_HOST_APPLIER);
            archDescriptor.offset = (uint32_t)sliceOffset;
            archDescriptor.size = (uint32_t)sliceSize;
            FAT_ARCH_APPLY_BYTE_ORDER(&archDescriptor, HOST_TO_BIG_APPLIER);
            memory_stream_write(fat->headerStream, archDescriptorOff, sizeof(archDescriptor), &archDescriptor);
        }
    }
}

Fat *fat_init_from_memory_stream(MemoryStream *stream)
{
    Fat *fat = malloc(sizeof(Fat));
    if (!fat) return NULL;
    memset(fat, 0, sizeof(Fat));

    fat->stream = memory_stream_retain(stream);
    memory_stream_register_for_size_changes(stream, fat_will_change_size, fat_did_change_size, fat);

    struct fat_header fatHeader;
    if (fat_read_at_offset(fat, 0, sizeof(fatHeader), &fatHeader) != 0) goto fail;
    FAT_HEADER_APPLY_BYTE_ORDER(&fatHeader, BIG_TO_HOST_APPLIER);

    if (fatHeader.magic == FAT_MAGIC || fatHeader.magic == FAT_MAGIC_64) {
        size_t archSize = fatHeader.magic == FAT_MAGIC_64 ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
        fat->headerStream = memory_stream_create_substream(stream, 0, sizeof(struct fat_header) + fatHeader.nfat_arch * archSize);
    }
    else {
        fat->headerStream = memory_stream_create_substream(stream, 0, 0);
    }

    if (fat_parse_slices(fat) != 0) goto fail;

    return fat;

fail:
    fat_free(fat);
    return NULL;
}

Fat *fat_dsc_init_from_memory_stream(MemoryStream *stream, DyldSharedCache *containingCache, DyldSharedCacheImage *cacheImage)
{
    Fat *fat = fat_init_from_memory_stream(stream);
    if (fat) {
        for (int i = 0; i < fat->slicesCount; i++) {
            fat->slices[i]->containingCache = containingCache;
            fat->slices[i]->cacheImage = cacheImage;
        }
    }
    return fat;
}

Fat *fat_init_from_path(const char *filePath, int flags)
{
    int fileStreamFlags = 0;
    if (flags & FAT_OPEN_CREATE) {
        fileStreamFlags |= 0; //TODO
    }
    if (flags & FAT_OPEN_WRITABLE) {
        fileStreamFlags |= FILE_STREAM_FLAG_WRITABLE;
    }

    MemoryStream *stream = file_stream_init_from_path(filePath, fileStreamFlags);
    if (stream) {
        Fat *fat = fat_init_from_memory_stream(stream);
        memory_stream_release(stream);
        return fat;
    }
    return NULL;
}

int fat_add_macho_slice(Fat *fat, struct fat_arch_64 *archDescriptor, MachO *macho)
{
    fat->slicesCount++;
    fat->slices = realloc(fat->slices, sizeof(MachO*) * fat->slicesCount);

    MemoryStream *fatStream = fat_get_stream(fat);
    MemoryStream *machoStream = macho_get_stream(macho);
    
    uint64_t alignment = 1 << archDescriptor->align;
    uint64_t fatSize = memory_stream_get_size(fatStream);

    uint64_t machOStartInFat = roundup(fatSize, alignment);
    uint64_t machoSize = memory_stream_get_size(machoStream);

    uint64_t alignmentPadding = machOStartInFat - fatSize;
    memory_stream_expand(fatStream, 0, alignmentPadding + machoSize);
    memory_stream_copy_data(machoStream, 0, fatStream, machOStartInFat, machoSize);

    MemoryStream *machoSubstream = memory_stream_create_substream(fatStream, machOStartInFat, machoSize);
    MachO *machOToAdd = macho_init_from_fat_substream(fat, archDescriptor, machoSubstream);

    fat->slices[fat->slicesCount - 1] = machOToAdd;
    return 0;
}
