#include "MemorySubstream.h"

#include "Util.h"
#include <sys/param.h>

int memory_stream_change_substream_size(MemoryStream *stream, MemoryStream *substream, int64_t sizeDelta)
{
	if (sizeDelta == 0) return 0;

	struct MemorySubstreamContext *substreamCtx = substream->context;

	uint64_t origSize = memory_stream_get_size(substreamCtx->parentStream);
	uint64_t origEndOffset = substreamCtx->offset + substreamCtx->size;
    
    // Handle alignment
    // First check if a stream starts at the aligned size of this stream
    MemoryStream *nextStreamForAlignment = NULL;
    for (int i = 0; i < stream->substreamCount; i++) {
        MemoryStream *curSubstream = stream->substreams[i];
        if (curSubstream != substream) {
            struct MemorySubstreamContext *curSubtreamCtx = curSubstream->context;
            if (curSubtreamCtx->startAlignment) {
                uint64_t probeOffset = roundup(substreamCtx->offset + substreamCtx->size, curSubtreamCtx->startAlignment);
                if (curSubtreamCtx->offset == probeOffset) {
                    nextStreamForAlignment = curSubstream;
                }
            }
        }
    }
    int64_t alignmentDelta = 0;
    if (nextStreamForAlignment) {
        // Align that stream and all streams after it by the delta between where the stream would end up at without alignment and where it should end up
        struct MemorySubstreamContext *nextStreamForAlignmentCtx = nextStreamForAlignment->context;
        uint64_t nextStreamWouldStart = (nextStreamForAlignmentCtx->offset + sizeDelta);
        uint64_t nextStreamShouldStart = roundup(substreamCtx->offset + substreamCtx->size + sizeDelta, nextStreamForAlignmentCtx->startAlignment);
        alignmentDelta = nextStreamShouldStart - nextStreamWouldStart;
        
        // Ensure the data is moved correctly too
        origEndOffset = nextStreamForAlignmentCtx->offset;
    }
    
    int64_t shiftDelta = (sizeDelta + alignmentDelta);

	// Check with the owning object of the substream whether the size change is OK
	if (substream->willChangeSize) {
		if (substream->willChangeSize(substream->owningObject, substream, shiftDelta) == -1) {
			return -1;
		}
	}

	// Update substream size
	substreamCtx->size += sizeDelta;

	// Update other substreams after ours
	for (int i = 0; i < stream->substreamCount; i++) {
		MemoryStream *curSubstream = stream->substreams[i];
		if (curSubstream != substream) {
			struct MemorySubstreamContext *curSubstreamCtx = curSubstream->context;
			if (curSubstreamCtx->offset >= origEndOffset) {
				curSubstreamCtx->offset += shiftDelta;
			}
		}
	}
    
	// We update all the offsets before doing the actual expansion so the update handlers
	// called by memory_stream_(expand/trim) always have the new offset information

	// Expand parent stream if needed
	if (shiftDelta > 0) {
		memory_stream_expand(substreamCtx->parentStream, 0, shiftDelta);
	}

	// Move all data after the substream either forward or backwards
	memory_stream_copy_data(substreamCtx->parentStream, origEndOffset, stream, origEndOffset + shiftDelta, origSize - origEndOffset);

	// Trim parent stream if needed
	if (shiftDelta < 0) {
		memory_stream_trim(substreamCtx->parentStream, 0, -shiftDelta);
	}

	// Tell the owning object the size change is complete
	if (substream->didChangeSize) {
		substream->didChangeSize(substream->owningObject, substream, shiftDelta);
	}

	return 0;
}

int memory_substream_read(MemoryStream *stream, uint64_t offset, size_t size, void *outBuf)
{
	struct MemorySubstreamContext *context = stream->context;

	uint64_t readEnd = offset + size;
	if (readEnd > (context->offset + context->size)) return -1;

    if (memory_stream_read(context->parentStream, context->offset + offset, size, outBuf) == 0) return size;
    return 0;
}

int memory_substream_write(MemoryStream *stream, uint64_t offset, size_t size, const void *inBuf)
{
	struct MemorySubstreamContext *context = stream->context;

	uint64_t writeEnd = offset + size;
	if (writeEnd > (context->offset + context->size)) return -1;

    if (memory_stream_write(context->parentStream, context->offset + offset, size, inBuf) == 0) return size;
    return 0;
}

int memory_substream_get_size(MemoryStream *stream, size_t *sizeOut)
{
	struct MemorySubstreamContext *context = stream->context;
    *sizeOut = context->size;
	return 0;
}

uint8_t *memory_substream_get_raw_ptr(MemoryStream *stream)
{
	struct MemorySubstreamContext *context = stream->context;

	uint8_t *parentPtr = memory_stream_get_raw_pointer(context->parentStream);
	if (!parentPtr) return NULL;

	return &parentPtr[context->offset];
}

int memory_substream_trim(MemoryStream *stream, size_t trimAtStart, size_t trimAtEnd)
{
	struct MemorySubstreamContext *context = stream->context;

	// When shrinking a substream, we need to determine how many bytes it expands
	// Then we need to expand the parent stream by that amount
	// And move all memory after our substream by that amount
	// Then we have to enumerate ALL substreams and for every one that is after ours, we need to adjust the offset
	// Finally, the willChangeSize has to be invoked to handle updates to e.g. headers with offsets in the file format

	uint32_t newSize = context->size - trimAtStart - trimAtEnd;
	if (trimAtStart > 0) {
		int r = memory_stream_copy_data(stream, trimAtStart, stream, 0, newSize);
		if (r != 0) return r;
	}

	return memory_stream_change_substream_size(context->parentStream, stream, newSize - context->size);
}

int memory_substream_expand(MemoryStream *stream, size_t expandAtStart, size_t expandAtEnd)
{
	struct MemorySubstreamContext *context = stream->context;

	// When expanding a substream, we need to determine how many bytes it expands
	// Then we need to expand the parent stream by that amount
	// And move all memory after our substream by that amount
	// Then we have to enumerate ALL substreams and for every one that is after ours, we need to adjust the offset
	// Finally, the willChangeSize has to be invoked to handle updates to e.g. headers with offsets in the file format

	int r = memory_stream_change_substream_size(context->parentStream, stream, (expandAtStart + expandAtEnd));
	if (r != 0) return r;

	if (expandAtStart > 0) {
		memory_stream_copy_data(stream, 0, stream, expandAtStart, context->size);
		memory_stream_memset(stream, 0, 0x0, expandAtStart);
	}

	return 0;
}

MemoryStream *memory_substream_create_substream(MemoryStream *stream, uint64_t offset, size_t size)
{
	return memory_substream_init_from_stream(stream, offset, size);
}

void memory_substream_free(MemoryStream *stream)
{
	struct MemorySubstreamContext *context = stream->context;
	if (context) {
		free(context);
	}
}

MemoryStream *memory_substream_init_from_stream(MemoryStream *parentStream, uint64_t offset, size_t size)
{
	MemoryStream *stream = memory_stream_base_init();
    if (!stream) return NULL;

	MemorySubstreamContext *context = malloc(sizeof(MemorySubstreamContext));
	if (!context) return NULL;

	context->parentStream = parentStream;
	context->offset = offset;
	context->size = size;

	stream->context = context;
    stream->flags = 0;

    stream->read = memory_substream_read;
    stream->write = memory_substream_write;
    stream->getSize = memory_substream_get_size;
	stream->getRawPtr = memory_substream_get_raw_ptr;

    stream->trim = memory_substream_trim;
    stream->expand = memory_substream_expand;

    stream->createSubstream = memory_substream_create_substream;
    stream->free = memory_substream_free;
	return stream;
}

int memory_substream_get_bounds(MemoryStream *stream, uint64_t *offset, size_t *size)
{
    // Not a substream
    if (stream->read != memory_substream_read) return -1;
    
    struct MemorySubstreamContext *context = stream->context;
    if (offset) *offset = context->offset;
    if (size) *size = context->size;
    return 0;
}

int memory_substream_set_start_alignment(MemoryStream *stream, uint64_t startAlignment)
{
    // Not a substream
    if (stream->read != memory_substream_read) return -1;

    struct MemorySubstreamContext *context = stream->context;
    context->startAlignment = startAlignment;
    return 0;
}
