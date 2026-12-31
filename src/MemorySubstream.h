#ifndef MEMORY_SUBSTREAM_H
#define MEMORY_SUBSTREAM_H

#include "MemoryStream.h"

typedef struct MemorySubstreamContext {
	MemoryStream *parentStream;
	uint64_t offset;
	size_t size;
    uint64_t startAlignment;
} MemorySubstreamContext;

MemoryStream *memory_substream_init_from_stream(MemoryStream *parentStream, uint64_t offset, size_t size);
int memory_substream_get_bounds(MemoryStream *stream, uint64_t *offset, size_t *size);
int memory_substream_set_start_alignment(MemoryStream *stream, uint64_t startAlignment);

#endif // MEMORY_SUBSTREAM_H
