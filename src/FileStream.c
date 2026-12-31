#include "FileStream.h"
#include "MemorySubstream.h"
#include <sys/fcntl.h>
#include <errno.h>
#include <os/log.h>

static int file_stream_read(MemoryStream *stream, uint64_t offset, size_t size, void *outBuf)
{
    FileStreamContext *context = stream->context;
    lseek(context->fd, offset, SEEK_SET);
    int r = read(context->fd, outBuf, size);
    return r;
}

static int file_stream_write(MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf)
{
    FileStreamContext *context = stream->context;

    // We can't write to non mutable files
    if ((stream->flags & MEMORY_STREAM_FLAG_MUTABLE) == 0) return -1;

    size_t sizeToExpand = 0;
    // only expand when possible
    if ((offset + size) > context->fileSize) {
        if (((stream->flags | MEMORY_STREAM_FLAG_AUTO_RESIZE) == 0)) {
            printf("Error: file_stream_write failed, file is not auto expandable.\n");
            return -1;
        }
        sizeToExpand = (offset + size) - context->fileSize;
    }

    context->fileSize += sizeToExpand;

    lseek(context->fd, offset, SEEK_SET);
    return write(context->fd, inBuf, size);
}

static int file_stream_get_size(MemoryStream *stream, size_t *sizeOut)
{
    FileStreamContext *context = stream->context;
    *sizeOut = context->fileSize;
    return 0;
}

static MemoryStream *file_stream_create_substream(MemoryStream *stream, uint64_t offset, size_t size)
{
    return memory_substream_init_from_stream(stream, offset, size);
}

static MemoryStream *file_stream_clone(MemoryStream *stream)
{
    FileStreamContext *context = stream->context;
    int thisFlags = 0;
    if (stream->flags & MEMORY_STREAM_FLAG_MUTABLE) {
        thisFlags |= FILE_STREAM_FLAG_WRITABLE;
    }
    if (stream->flags & MEMORY_STREAM_FLAG_AUTO_RESIZE) {
        thisFlags |= FILE_STREAM_FLAG_AUTO_RESIZE;
    }
    return file_stream_init_from_file_descriptor(context->fd, thisFlags);
}

static int file_stream_trim(MemoryStream *stream, size_t trimAtStart, size_t trimAtEnd)
{
    FileStreamContext *context = stream->context;
    if ((int64_t)context->fileSize - (trimAtStart + trimAtEnd) < 0) {
        return -1;
    }

    // Check if the owning object can support this operation
    if (stream->willChangeSize) {
        if (stream->willChangeSize(stream->owningObject, stream, -(trimAtStart + trimAtEnd)) == -1) {
            return -1;
        }
    }
    
    uint32_t newSize = context->fileSize - trimAtStart - trimAtEnd;
    if (trimAtStart > 0) {
        memory_stream_copy_data(stream, trimAtStart, stream, 0, newSize);
    }
    ftruncate(context->fd, newSize);

    // Tell the owning object the size change is complete
    if (stream->didChangeSize) {
        stream->didChangeSize(stream->owningObject, stream, -(trimAtStart + trimAtEnd));
    }

    return 0;
}

static int file_stream_expand(MemoryStream *stream, size_t expandAtStart, size_t expandAtEnd)
{
    FileStreamContext *context = stream->context;

    // Check if the owning object can support this operation
    if (stream->willChangeSize) {
        if (stream->willChangeSize(stream->owningObject, stream, expandAtStart+expandAtEnd) == -1) {
            return -1;
        }
    }

    lseek(context->fd, 0, SEEK_END);
    for (size_t i = 0; i < (expandAtStart + expandAtEnd); i++) {
        char buf = 0;
        write(context->fd, &buf, 1);
    }

    if (expandAtStart > 0) {
        memory_stream_copy_data(stream, 0, stream, expandAtStart, memory_stream_get_size(stream));
        memory_stream_memset(stream, 0, 0x0, expandAtStart);
    }

    context->fileSize += (expandAtStart + expandAtEnd);

    // Tell the owning object the size change is complete
    if (stream->didChangeSize) {
        stream->didChangeSize(stream->owningObject, stream, expandAtStart+expandAtEnd);
    }

    return 0;
}

static void file_stream_free(MemoryStream *stream)
{
    FileStreamContext *context = stream->context;
    if (context) {
        if (context->fd > 0) {
            if (stream->flags & MEMORY_STREAM_FLAG_OWNS_DATA) {
                if (close(context->fd) != 0) {
                    perror("close");
                }
            }
        }
        free(context);
    }
}

MemoryStream *file_stream_init_from_file_descriptor_nodup(int fd, uint32_t flags)
{
    MemoryStream *stream = memory_stream_base_init();
    if (!stream) return NULL;

    struct stat s;
    int statRes = fstat(fd, &s);
    if (statRes != 0) {
        printf("Error: stat returned %d for %d.\n", statRes, fd);
        goto fail;
    }

    FileStreamContext *context = malloc(sizeof(FileStreamContext));
    context->fd = fd;
    context->fileSize = s.st_size;

    stream->context = context;
    stream->flags = 0;
    if (flags & FILE_STREAM_FLAG_WRITABLE) {
        stream->flags |= MEMORY_STREAM_FLAG_MUTABLE;
    }
    if (flags & FILE_STREAM_FLAG_AUTO_RESIZE) {
        stream->flags |= MEMORY_STREAM_FLAG_AUTO_RESIZE;
    }

    stream->read = file_stream_read;
    stream->write = file_stream_write;
    stream->getSize = file_stream_get_size;

    stream->trim = file_stream_trim;
    stream->expand = file_stream_expand;

    stream->createSubstream = file_stream_create_substream;
    stream->clone = file_stream_clone;
    stream->free = file_stream_free;

    return stream;

fail:
    file_stream_free(stream);
    return NULL;
}

MemoryStream *file_stream_init_from_file_descriptor(int fd, uint32_t flags)
{
    MemoryStream *stream = file_stream_init_from_file_descriptor_nodup(dup(fd), flags);
    if (stream) {
        stream->flags |= MEMORY_STREAM_FLAG_OWNS_DATA;
    }
    return stream;
}

MemoryStream *file_stream_init_from_path(const char *path, uint32_t flags)
{
    int openFlags = 0;
    if (flags & FILE_STREAM_FLAG_WRITABLE) {
        openFlags = O_RDWR | O_CREAT;
    }
    else {
        openFlags = O_RDONLY;
    }
    int fd = open(path, openFlags);
    if (fd < 0) {
        printf("Failed to open %s: %s\n", path, strerror(errno));
        return NULL;
    }

    MemoryStream *stream = file_stream_init_from_file_descriptor_nodup(fd, flags);
    if (stream) {
        stream->flags |= MEMORY_STREAM_FLAG_OWNS_DATA;
    }
    return stream;
}
