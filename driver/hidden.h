#ifndef _WG_HIDDEN_H
#define _WG_HIDDEN_H

#include "device.h"
#include "peer.h"
#include "memory.h"


#if defined(_MSC_VER)
#    define PACKED_STRUCT __pragma(pack(push, 1))
#    define END_PACKED_STRUCT __pragma(pack(pop))
#elif defined(__GNUC__) || defined(__CLANG__)
#    define PACKED_STRUCT
#    define END_PACKED_STRUCT __attribute__((packed))
#endif


_IRQL_requires_max_(DISPATCH_LEVEL)
_Return_type_success_(return == TRUE)
_Must_inspect_result_
BOOLEAN PrepareNetBufferListHidden(_Inout_ NET_BUFFER_LIST *Nbl, _In_ WG_DEVICE *wg);

VOID AddHiddenHandshake(WSK_BUF *wsk, UINT8 *buffer, WG_PEER *peer);

BOOLEAN AddHiddenHandshakeCookie(WSK_BUF *wsk, UINT8 *buffer, WG_DEVICE *wg);

VOID AddHiddenData(NET_BUFFER *nb, WG_PEER *peer, ULONG dataLen);

VOID HiddenRandomDriverEntry(VOID);

_IRQL_requires_max_(DISPATCH_LEVEL)
UINT64 HiddenFastRandomU64(VOID);

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID HiddenFastRandomBytes(_Out_writes_bytes_(Length) VOID *Buffer, _In_ SIZE_T Length);

PACKED_STRUCT
struct quic_short_like {
	UINT8 flags;
	UINT8 noize;
} END_PACKED_STRUCT;

#define HIDDEN_NOIZE 63
#define HIDDEN_HEADER_LEN (sizeof(struct quic_short_like) + HIDDEN_NOIZE)

#endif
