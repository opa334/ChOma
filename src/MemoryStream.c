#include "MemoryStream.h"
#include "Util.h"

#define TRANSIT_BUFFER_SIZE 0x1000

MemoryStream *memory_stream_base_init(void)
{
    MemoryStream *stream = malloc(sizeof(MemoryStream));
    if (!stream) return NULL;
    memset(stream, 0, sizeof(MemoryStream));
    stream->refcnt = 1;
    return stream;
}

void memory_stream_register_for_size_changes(MemoryStream *stream, int (*willChangeSize)(void *, MemoryStream *, size_t), void (*didChangeSize)(void *, MemoryStream *, size_t), void *owningObject)
{
    if (stream) {
        stream->willChangeSize = willChangeSize;
        stream->didChangeSize = didChangeSize;
        stream->owningObject = owningObject;
    }
}

int memory_stream_read(MemoryStream *stream, uint64_t offset, size_t size, void *outBuf)
{
    if (stream->read) {
        int ret = stream->read(stream, offset, size, outBuf);
        if (ret != size) { return -1; }
        return 0;
    }
    return -1;
}

int memory_stream_write(MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf)
{
    if (stream->write) {
        int ret = stream->write(stream, offset, size, inBuf);
        if (ret != size) { return -1; }
        return 0;
    }
    return -1;
}

int memory_stream_insert(MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf)
{
    if (!(stream->flags & MEMORY_STREAM_FLAG_MUTABLE)) goto fail;

    size_t streamSize = memory_stream_get_size(stream);
    if (memory_stream_expand(stream, 0, size) != 0) goto fail;
    if (memory_stream_copy_data(stream, offset, stream, offset + size, streamSize-offset) != 0) goto fail;
    if (memory_stream_write(stream, offset, size, inBuf) != 0) goto fail;
    return 0;

fail:
    printf("Error: memory_stream_insert failed\n");
    return -1;
}

int memory_stream_delete(MemoryStream *stream, uint64_t offset, size_t size)
{
    if (size == 0) return 0;
    if (!(stream->flags & MEMORY_STREAM_FLAG_MUTABLE)) goto fail;

    size_t streamSize = memory_stream_get_size(stream);
    if (memory_stream_copy_data(stream, offset+size, stream, offset, streamSize-(offset+size)) != 0) goto fail;
    if (memory_stream_trim(stream, 0, size) != 0) goto fail;
    return 0;

fail:
    printf("Error: memory_stream_delete failed\n");
    return -1;
}

int memory_stream_read_string(MemoryStream *stream, uint64_t offset, char **outString)
{
    size_t size = 0;
    char c = 1;
    while (c != 0) {
        int r = memory_stream_read(stream, offset+size, sizeof(c), &c);
        if (r != 0) return r;
        size++;
    }

    *outString = malloc(size+1);
    return memory_stream_read(stream, offset, size+1, *outString);
}

int memory_stream_write_string(MemoryStream *stream, uint64_t offset, const char *string)
{
    size_t size = strlen(string) + 1;
    return memory_stream_write(stream, offset, size, string);
}

size_t memory_stream_get_size(MemoryStream *stream)
{
    if (stream->getSize) {
        size_t sizeOut = 0;
        if (stream->getSize(stream, &sizeOut) == 0) return sizeOut;
    }
    return MEMORY_STREAM_SIZE_INVALID;
}

uint8_t *memory_stream_get_raw_pointer(MemoryStream *stream)
{
    if (stream->getRawPtr) {
        return stream->getRawPtr(stream);
    }
    return NULL;
}

uint32_t memory_stream_get_flags(MemoryStream *stream)
{
    return stream->flags;
}

MemoryStream *memory_stream_create_substream(MemoryStream *stream, uint64_t offset, size_t size)
{
    if (stream->createSubstream) {
        MemoryStream *substream = stream->createSubstream(stream, offset, size);
        if (substream) {
            stream->substreams = realloc(stream->substreams, sizeof(MemoryStream *) * ++stream->substreamCount);
            stream->substreams[stream->substreamCount-1] = memory_stream_retain(substream);
            return substream;
        }
    }

    return NULL;
}

static void _memory_stream_clone(MemoryStream *clone, MemoryStream *stream)
{
    clone->read = stream->read;
    clone->write = stream->write;
    clone->getSize = stream->getSize;
    clone->getRawPtr = stream->getRawPtr;

    clone->trim = stream->trim;
    clone->expand = stream->expand;

    clone->createSubstream = stream->createSubstream;
    clone->clone = stream->clone;
    clone->free = stream->free;
}

MemoryStream *memory_stream_clone(MemoryStream *stream)
{
    if (stream->clone) {
        MemoryStream *clone = stream->clone(stream);
        if (clone) {
            _memory_stream_clone(clone, stream);
            return clone;
        }
    }
    return NULL;
}

int memory_stream_trim(MemoryStream *stream, size_t trimAtStart, size_t trimAtEnd)
{
    if (trimAtStart == 0 && trimAtEnd == 0) return 0;

    if (stream->trim) {
        return stream->trim(stream, trimAtStart, trimAtEnd);
    }
    return -1;
}

int memory_stream_expand(MemoryStream *stream, size_t expandAtStart, size_t expandAtEnd)
{
    if (expandAtStart == 0 && expandAtEnd == 0) return 0;

    if (stream->expand) {
        return stream->expand(stream, expandAtStart, expandAtEnd);
    }
    return -1;
}

int memory_stream_copy_data(MemoryStream *originStream, uint64_t originOffset, MemoryStream *targetStream, uint64_t targetOffset, size_t size)
{
    size_t originSize = memory_stream_get_size(originStream);
    size_t targetSize = memory_stream_get_size(targetStream);
    if (originSize == MEMORY_STREAM_SIZE_INVALID || targetSize == MEMORY_STREAM_SIZE_INVALID) {
        printf("Error: memory_stream_copy_data failed, invalid size detected (%#zx %#zx)\n", originSize, targetSize);
        abort();
        return -1;
    }

    if (originOffset + size > originSize) {
        printf("Error: memory_stream_copy_data failed, originOffset OOB\n");
        return -1;
    }
    if (targetOffset + size > targetSize && !(memory_stream_get_flags(targetStream) | MEMORY_STREAM_FLAG_AUTO_RESIZE)) {
        printf("Error: memory_stream_copy_data failed, targetOffset OOB\n");
        return -1;
    }

    bool backwards = (originStream == targetStream) && (targetOffset > originOffset);

    uint8_t buffer[TRANSIT_BUFFER_SIZE];
    for (uint32_t copiedSize = 0; copiedSize < size; copiedSize += TRANSIT_BUFFER_SIZE) {
        uint64_t remainingSize = size - copiedSize;
        uint64_t sizeToCopy = TRANSIT_BUFFER_SIZE;
        if (remainingSize < sizeToCopy) {
            sizeToCopy = remainingSize;
        }

        uint64_t readOffset = backwards ? ((originOffset + (size - copiedSize)) - sizeToCopy) : (originOffset + copiedSize);
        uint64_t writeOffset = backwards ? ((targetOffset + (size - copiedSize)) - sizeToCopy) : (targetOffset + copiedSize);

        int rr = memory_stream_read(originStream, readOffset, sizeToCopy, buffer);
        if (rr != 0) {
            printf("Error: memory_stream_copy_data failed on memory_stream_read (%d)\n", rr); abort();
            return rr;
        }
        int wr = memory_stream_write(targetStream, writeOffset, sizeToCopy, buffer);
        if (wr != 0) {
            printf("Error: memory_stream_copy_data failed on memory_stream_write (%d)\n", wr);
            return rr;
        }
    }

    return 0;
}

int memory_stream_memset(MemoryStream *stream, uint64_t offset, char fill, size_t size)
{
    uint8_t buffer[TRANSIT_BUFFER_SIZE];
    memset(buffer, fill, TRANSIT_BUFFER_SIZE);
    for (uint32_t copiedSize = 0; copiedSize < size; copiedSize += TRANSIT_BUFFER_SIZE) {
        uint64_t remainingSize = size - copiedSize;
        uint64_t sizeToWrite = TRANSIT_BUFFER_SIZE;
        if (remainingSize < sizeToWrite) {
            sizeToWrite = remainingSize;
        }

        memory_stream_write(stream, offset + copiedSize, sizeToWrite, buffer);
    }

    return 0;
}

int memory_stream_find_memory(MemoryStream *stream, uint64_t searchStartOffset, uint64_t searchEndOffset, void *bytes, void *mask, size_t nbytes, uint16_t alignment, uint64_t *foundOffsetOut)
{
    __block int r = -1;
    enumerate_range(searchStartOffset, searchEndOffset, alignment, nbytes, ^bool(uint64_t cur) {
        uint8_t buf[nbytes];
        memory_stream_read(stream, cur, nbytes, buf);
        if (!memcmp_masked(buf, bytes, mask, nbytes)) {
            *foundOffsetOut = cur;
            r = 0;
            return false;
        }
        return true;
    });
    return r;
}

MemoryStream *memory_stream_retain(MemoryStream *stream)
{
    if (stream->refcnt == UINT32_MAX) abort();
    stream->refcnt++;
    return stream;
}

static void _memory_stream_free(MemoryStream *stream)
{
    for (uint32_t i = 0; i < stream->substreamCount; i++) {
        memory_stream_release(stream->substreams[i]);
    }
    if (stream->free) {
        stream->free(stream);
    }
    free(stream);
}

void memory_stream_release(MemoryStream *stream)
{
    if (stream->refcnt == 0) abort();
    stream->refcnt--;
    if (stream->refcnt == 0) _memory_stream_free(stream);
}
