#include "BufferedStream.h"
#include "MemoryStream.h"
#include "MemorySubstream.h"

#include <stdlib.h>

static int buffered_stream_expand(MemoryStream *stream, size_t expandAtStart, size_t expandAtEnd);

static int buffered_stream_read(MemoryStream *stream, uint64_t offset, size_t size, void *outBuf)
{
    BufferedStreamContext *context = stream->context;
    if ((offset + size) > context->bufferSize) {
        printf("Error: cannot read %zx bytes at %llx, maximum is %zx.\n", size, offset, context->bufferSize);
        return -1;
    }

    memcpy(outBuf, context->buffer + offset, size);
    return size;
}

static int buffered_stream_write(MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf)
{
    BufferedStreamContext *context = stream->context;

    bool expandAllowed = (stream->flags & MEMORY_STREAM_FLAG_AUTO_RESIZE);
    bool needsExpand = (offset + size) > context->bufferSize;

    if (needsExpand && !expandAllowed) {
        printf("Error: cannot write %zx bytes at %llx, maximum is %zx.\n", size, offset, context->bufferSize);
        return -1;
    }

    if (needsExpand) {
        buffered_stream_expand(stream, 0, (offset + size) - context->bufferSize);
    }

    memcpy(context->buffer + offset, inBuf, size);
    return size;
}

static int buffered_stream_get_size(MemoryStream *stream, size_t *sizeOut)
{
    BufferedStreamContext *context = stream->context;
    *sizeOut = context->bufferSize;
    return 0;
}

static uint8_t *buffered_stream_get_raw_pointer(MemoryStream *stream)
{
    BufferedStreamContext *context = stream->context;
    return context->buffer;
}

static int buffered_stream_trim(MemoryStream *stream, size_t trimAtStart, size_t trimAtEnd)
{
    BufferedStreamContext *context = stream->context;

    uint64_t newSize = context->bufferSize - trimAtStart - trimAtEnd;

    if (trimAtStart >= context->bufferSize) return -1;
    if (trimAtEnd >= context->bufferSize) return -1;
    if (newSize >= context->bufferSize) return -1;

    uint8_t *newBuffer = malloc(newSize);
    if (!newBuffer) return -1;

    memcpy(newBuffer, &context->buffer[trimAtStart], context->bufferSize - trimAtEnd);

    free(context->buffer);
    context->buffer = newBuffer;
    context->bufferSize = newSize;

    return 0;
}

static int buffered_stream_expand(MemoryStream *stream, size_t expandAtStart, size_t expandAtEnd)
{
    BufferedStreamContext *context = stream->context;

    size_t newSize = context->bufferSize + expandAtStart + expandAtEnd;
    if (newSize <= context->bufferSize) return -1;

    uint8_t *newBuffer = malloc(newSize);
    memset(&newBuffer[0],                                 0,               expandAtStart);
    memcpy(&newBuffer[expandAtStart],                     context->buffer, context->bufferSize);
    memset(&newBuffer[expandAtStart+context->bufferSize], 0,               expandAtEnd);

    context->buffer = newBuffer;
    context->bufferSize = newSize;

    return 0;
}

static MemoryStream *buffered_stream_create_substream(MemoryStream *stream, uint64_t offset, size_t size)
{
    return memory_substream_init_from_stream(stream, offset, size);
}

static MemoryStream *buffered_stream_clone(MemoryStream *stream)
{
    BufferedStreamContext *context = stream->context;
    return buffered_stream_init_from_buffer(context->buffer, context->bufferSize, stream->flags);
}

static void buffered_stream_free(MemoryStream *stream)
{
    BufferedStreamContext *context = stream->context;
    if (context->buffer) {
        if (stream->flags & MEMORY_STREAM_FLAG_OWNS_DATA) {
            free(context->buffer);
        }
    }
    free(context);
}

static int _buffered_stream_init(MemoryStream *stream)
{
    stream->read = buffered_stream_read;
    stream->write = buffered_stream_write;
    stream->getSize = buffered_stream_get_size;
    stream->getRawPtr = buffered_stream_get_raw_pointer;

    stream->trim = buffered_stream_trim;
    stream->expand = buffered_stream_expand;

    stream->createSubstream = buffered_stream_create_substream;
    stream->clone = buffered_stream_clone;
    stream->free = buffered_stream_free;

    stream->flags = MEMORY_STREAM_FLAG_MUTABLE;
    return 0;
}

MemoryStream *buffered_stream_init_from_buffer_nocopy(void *buffer, size_t bufferSize, uint32_t flags)
{
    MemoryStream *stream = memory_stream_base_init();
    if (!stream) return NULL;

    BufferedStreamContext *context = malloc(sizeof(BufferedStreamContext));
    context->buffer = buffer;
    context->bufferSize = bufferSize;

    stream->context = context;
    if (_buffered_stream_init(stream) != 0) goto fail;

    if (flags & BUFFERED_STREAM_FLAG_AUTO_EXPAND) {
        stream->flags |= MEMORY_STREAM_FLAG_AUTO_RESIZE;
    }

    return stream;

fail:
    buffered_stream_free(stream);
    return NULL;
}

MemoryStream *buffered_stream_init_from_buffer(void *buffer, size_t bufferSize, uint32_t flags)
{
    void *copy = malloc(bufferSize);
    if (!copy) return NULL;
    memcpy(copy, buffer, bufferSize);
    MemoryStream *stream = buffered_stream_init_from_buffer_nocopy(copy, bufferSize, flags);
    if (stream) {
        stream->flags |= MEMORY_STREAM_FLAG_OWNS_DATA;
    }
    return stream;
}