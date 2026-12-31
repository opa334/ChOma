#ifndef MEMORY_STREAM_H
#define MEMORY_STREAM_H

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>

#define MEMORY_STREAM_FLAG_OWNS_DATA (1 << 0)
#define MEMORY_STREAM_FLAG_MUTABLE (1 << 1)
#define MEMORY_STREAM_FLAG_AUTO_RESIZE (1 << 2)

#define MEMORY_STREAM_SIZE_INVALID (size_t)-1

/*

macho->stream: stream
stream->container = macho

macho_size_change_handler: registered on stream
gets invoked whenever macho size changes (via trim / expand call)
tells Fat to update it's header:
if slice that changed it's size is not last, adjust offset of all slices behind it (don't forget about alignment)
update size of slice that changed
return 0

*/

// A generic memory IO interface that is used throughout this project
// Can be backed by anything, just the functions have to be implemented
typedef struct s_MemoryStream {
   void *context;
   uint32_t flags;
   uint32_t refcnt;
   void *owningObject;

   uint32_t substreamCount;
   struct s_MemoryStream **substreams;

   int (*read)(struct s_MemoryStream *stream, uint64_t offset, size_t size, void *outBuf);
   int (*write)(struct s_MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf);
   int (*getSize)(struct s_MemoryStream *stream, size_t *sizeOut);
   uint8_t *(*getRawPtr)(struct s_MemoryStream *stream);

   int (*trim)(struct s_MemoryStream *stream, size_t trimAtStart, size_t trimAtEnd);
   int (*expand)(struct s_MemoryStream *stream, size_t expandAtStart, size_t expandAtEnd);

   struct s_MemoryStream *(*createSubstream)(struct s_MemoryStream *stream, uint64_t offset, size_t size);
   struct s_MemoryStream *(*clone)(struct s_MemoryStream *stream);
   void (*free)(struct s_MemoryStream *stream);

   //int (*changeContentHandler)(struct s_AbstractMemoryStreamContainer *container, struct s_MemoryStream *stream);
   int (*willChangeSize)(void *owner, struct s_MemoryStream *stream, size_t sizeDelta);
   void (*didChangeSize)(void *owner, struct s_MemoryStream *stream, size_t sizeDelta);
} MemoryStream;

MemoryStream *memory_stream_base_init(void);
void memory_stream_register_for_size_changes(MemoryStream *stream, int (*willChangeSize)(void *, MemoryStream *, size_t), void (*didChangeSize)(void *, MemoryStream *, size_t), void *owningObject);

int memory_stream_read(MemoryStream *stream, uint64_t offset, size_t size, void *outBuf);
int memory_stream_write(MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf);

int memory_stream_insert(MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf);
int memory_stream_delete(MemoryStream *stream, uint64_t offset, size_t size);

int memory_stream_read_string(MemoryStream *stream, uint64_t offset, char **outString);
int memory_stream_write_string(MemoryStream *stream, uint64_t offset, const char *string);

size_t memory_stream_get_size(MemoryStream *stream);
uint8_t *memory_stream_get_raw_pointer(MemoryStream *stream);
uint32_t memory_stream_get_flags(MemoryStream *stream);

MemoryStream *memory_stream_create_substream(MemoryStream *stream, uint64_t offset, size_t size);
MemoryStream *memory_stream_clone(MemoryStream *stream);
int memory_stream_trim(MemoryStream *stream, size_t trimAtStart, size_t trimAtEnd);
int memory_stream_expand(MemoryStream *stream, size_t expandAtStart, size_t expandAtEnd);

int memory_stream_copy_data(MemoryStream *originStream, uint64_t originOffset, MemoryStream *targetStream, uint64_t targetOffset, size_t size);
int memory_stream_memset(MemoryStream *stream, uint64_t offset, char fill, size_t size);
int memory_stream_find_memory(MemoryStream *stream, uint64_t searchStartOffset, uint64_t searchEndOffset, void *bytes, void *mask, size_t nbytes, uint16_t alignment, uint64_t *foundOffsetOut);

MemoryStream *memory_stream_retain(MemoryStream *stream);
void memory_stream_release(MemoryStream *stream);

#endif // MEMORY_STREAM_H