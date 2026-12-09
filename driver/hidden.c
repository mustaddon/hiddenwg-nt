#include "hidden.h"
#include "messages.h"
#include "peerlookup.h"
#include "queueing.h"

static VOID xor_mac2(VOID *skb, SIZE_T len, UINT32 zero, UINT32 *mask)
{
   UINT32 UNALIGNED *ptr = (UINT32 UNALIGNED *)((UINT8 *)skb + len - 16);
   ptr[0] ^= zero^mask[4];
   ptr[1] ^= zero^mask[5];
   ptr[2] ^= zero^mask[6];
   ptr[3] ^= zero^mask[7];
}

static VOID xor_init(VOID *skb, UINT32 *mask)
{
   UINT32 UNALIGNED *ptr = (UINT32 UNALIGNED *)(skb);
   UINT32 zero = ptr[0]^mask[0];
   ptr[1] ^= zero^mask[1];
   xor_mac2(skb, sizeof(MESSAGE_HANDSHAKE_INITIATION), zero, mask);
}

static VOID xor_resp(VOID *skb, UINT32 *mask)
{
   UINT32 UNALIGNED *ptr = (UINT32 UNALIGNED *)(skb);
   UINT32 zero = ptr[0]^mask[0];
   ptr[1] ^= zero^mask[1];
   ptr[2] ^= zero^mask[2];
   xor_mac2(skb, sizeof(MESSAGE_HANDSHAKE_RESPONSE), zero, mask);
}

static VOID xor_cook(VOID *skb, UINT32 *mask)
{
   UINT32 UNALIGNED *ptr = (UINT32 UNALIGNED *)(skb);
   UINT32 zero = ptr[0]^mask[0];
   ptr[1] ^= zero^mask[1];
}

static VOID xor_data(VOID *skb, UINT32 *mask)
{
   UINT32 UNALIGNED *ptr = (UINT32 UNALIGNED *)(skb);
   UINT32 zero = ptr[0]^mask[0];
   ptr[1] ^= zero^mask[1];
   ptr[2] ^= zero^mask[2];
   ptr[3] ^= zero^mask[3];
}

static void xor_head(UINT8 *quic, UINT8 *mask)
{
    quic[0] = (quic[0]&0xF0)|((quic[0]^mask[3])&0x0F);
    quic[1] ^= mask[7];
}

_Use_decl_annotations_
BOOLEAN PrepareNetBufferListHidden(NET_BUFFER_LIST *Nbl, WG_DEVICE *wg) 
{
    WSK_BUF *buffer = &NET_BUFFER_LIST_DATAGRAM_INDICATION(Nbl)->Buffer;
    if (buffer->Length < MESSAGE_MINIMUM_LENGTH)
        return FALSE;
    
    UINT8 *data = MemGetValidatedNetBufferListData(Nbl);
    if (!NT_SUCCESS(MemCopyFromMdl(data, buffer->Mdl, buffer->Offset, MESSAGE_MINIMUM_LENGTH)))
        return FALSE;

    xor_head(data, wg->StaticIdentity.StaticPublic);

    if ((data[0] & 0xE0) != 0x40)
        return FALSE;

    int type;
    ULONG hlen = 0;

    if ((data[0] & 1) == 0)
    {
        type = MESSAGE_TYPE_DATA;
        xor_data(data, (UINT32 *)wg->StaticIdentity.StaticPublic);
    }
    else
    {
        type = (int)data[1]>>6;
        hlen = sizeof(struct quic_short_like) + (data[1]&HIDDEN_NOIZE);

        if (buffer->Length < hlen)
            return FALSE;

        //NdisAdvanceNetBufferDataStart(NET_BUFFER_LIST_FIRST_NB(Nbl), hlen, FALSE, NULL); 
        buffer->Offset += hlen;
        buffer->Length -= hlen;
        NET_BUFFER_DATA_LENGTH(NET_BUFFER_LIST_FIRST_NB(Nbl)) -= hlen;
        //if (!(data = MemGetValidatedNetBufferListData(Nbl)) return FALSE;
        
        switch (type) {
            case MESSAGE_TYPE_HANDSHAKE_INITIATION:
                if ((buffer->Length < sizeof(MESSAGE_HANDSHAKE_INITIATION))
                    || !NT_SUCCESS(MemCopyFromMdl(data, buffer->Mdl, buffer->Offset, sizeof(MESSAGE_HANDSHAKE_INITIATION)))) 
                    return FALSE;
                xor_init(data, (UINT32 *)wg->StaticIdentity.StaticPublic);
                break;

            case MESSAGE_TYPE_HANDSHAKE_RESPONSE:
                if ((buffer->Length < sizeof(MESSAGE_HANDSHAKE_RESPONSE))
                    || !NT_SUCCESS(MemCopyFromMdl(data, buffer->Mdl, buffer->Offset, sizeof(MESSAGE_HANDSHAKE_RESPONSE)))) 
                    return FALSE;
                xor_resp(data, (UINT32 *)wg->StaticIdentity.StaticPublic);
                break;
                
            case MESSAGE_TYPE_HANDSHAKE_COOKIE:
                if ((buffer->Length < sizeof(MESSAGE_HANDSHAKE_COOKIE))
                    || !NT_SUCCESS(MemCopyFromMdl(data, buffer->Mdl, buffer->Offset, sizeof(MESSAGE_HANDSHAKE_COOKIE)))) 
                    return FALSE;
                xor_cook(data, (UINT32 *)wg->StaticIdentity.StaticPublic);
                break;
                
            case 0:
                if ((buffer->Length < MESSAGE_MINIMUM_LENGTH)
                    || !NT_SUCCESS(MemCopyFromMdl(data, buffer->Mdl, buffer->Offset, sizeof(MESSAGE_DATA)))) 
                    return FALSE;
                xor_data(data, (UINT32 *)wg->StaticIdentity.StaticPublic);
                type = MESSAGE_TYPE_DATA;
                break;
        }
    }

    ((UINT32_LE UNALIGNED *)(data))[0] = CpuToLe32(type);

    return TRUE;
}

VOID AddHiddenHandshake(WSK_BUF *wsk, UINT8 *buffer, WG_PEER *peer)
{
    UINT8 *quic = MmGetMdlVirtualAddress(wsk->Mdl);
    if (!quic) return;

    UINT8 type = buffer[0];
    UINT64 r = HiddenFastRandomU64();
    *(UINT32 *)buffer = (UINT32)(r >> 32);
    ULONG hlen = (ULONG)(r & HIDDEN_NOIZE);
    if(hlen>0) HiddenFastRandomBytes(quic + sizeof(struct quic_short_like), hlen);
    quic[0] = ((r >> 16) & 0x1E) | 0x41;
    quic[1] = (UINT8)((type << 6) | hlen);
    wsk->Length += sizeof(struct quic_short_like) + hlen;

    switch (type) {
        case MESSAGE_TYPE_HANDSHAKE_INITIATION:
            xor_init(buffer, (UINT32 *)peer->Handshake.RemoteStatic);
            break;

        case MESSAGE_TYPE_HANDSHAKE_RESPONSE:
            xor_resp(buffer, (UINT32 *)peer->Handshake.RemoteStatic);
            break;

        case MESSAGE_TYPE_HANDSHAKE_COOKIE:
            xor_cook(buffer, (UINT32 *)peer->Handshake.RemoteStatic);
            break;
    }

    xor_head(quic, peer->Handshake.RemoteStatic);
}

BOOLEAN AddHiddenHandshakeCookie(WSK_BUF *wsk, UINT8 *buffer, WG_DEVICE *wg)
{
    WG_PEER *peer = NULL;

    if (!IndexHashtableLookup(
            wg->IndexHashtable, 
            INDEX_HASHTABLE_HANDSHAKE | INDEX_HASHTABLE_KEYPAIR, 
            ((MESSAGE_HANDSHAKE_COOKIE *)buffer)->ReceiverIndex, 
            &peer))
        return FALSE;
   
    AddHiddenHandshake(wsk, buffer, peer);
    PeerPut(peer);
    return TRUE;
}

VOID AddHiddenData(NET_BUFFER *nb, WG_PEER *peer, ULONG dataLen)
{
    UINT8 *quic = MemGetValidatedNetBufferData(nb);
    UINT8 *buffer = quic;
    UINT64 r = HiddenFastRandomU64();

    *(UINT32 *)buffer = (UINT32)(r >> 32);

    if (dataLen > 896)
    {
        quic[0] = (*(UINT32 *)buffer & 0x1E) | 0x40;
    }
    else
    {
        UINT8 hlen = (UINT8)(r & HIDDEN_NOIZE);
        ULONG qlen = (ULONG)sizeof(struct quic_short_like) + hlen;
        buffer += qlen;
        NET_BUFFER_DATA_LENGTH(nb) += qlen;
        memmove(buffer, quic, dataLen);
        if (hlen > 0) HiddenFastRandomBytes(quic+sizeof(struct quic_short_like), hlen);
        quic[0] = ((r >> 16) & 0x1E) | 0x41;
        quic[1] = hlen;
    }

    xor_data(buffer, (UINT32 *)peer->Handshake.RemoteStatic);
    xor_head(quic, peer->Handshake.RemoteStatic);
}

#define HIDDEN_RNG_MAX_GROUPS 64
#define HIDDEN_RNG_SEED_MULTIPLIER 0x9E3779B97F4A7C15ULL
#define HIDDEN_RNG_MULTIPLIER 0x2545F4914F6CDD1DULL

typedef struct DECLSPEC_ALIGN(64) _HIDDEN_RNG_STATE {
    volatile UINT64 Value;
} HIDDEN_RNG_STATE;

static HIDDEN_RNG_STATE FastRngState[HIDDEN_RNG_MAX_GROUPS * MAXIMUM_PROC_PER_GROUP];
static UINT64 FastRngSeed;

static __forceinline SIZE_T HiddenRandomProcessorIndex(_In_ PROCESSOR_NUMBER *Processor)
{
    return (SIZE_T)Processor->Group * MAXIMUM_PROC_PER_GROUP + Processor->Number;
}

static __forceinline UINT64 HiddenRandomNext(_Inout_ volatile UINT64 *State)
{
    UINT64 X = *State;
    X ^= X >> 12;
    X ^= X << 25;
    X ^= X >> 27;
    *State = X;
    return X * HIDDEN_RNG_MULTIPLIER;
}

static volatile UINT64 *HiddenRandomAcquireState(_Out_ KIRQL *OldIrql, _Out_ BOOLEAN *Raised)
{
    PROCESSOR_NUMBER Processor;
    SIZE_T Index;
    UINT64 Seed;

    *Raised = KeGetCurrentIrql() < DISPATCH_LEVEL;
    if (*Raised)
        KeRaiseIrql(DISPATCH_LEVEL, OldIrql);

    KeGetCurrentProcessorNumberEx(&Processor);
    Index = HiddenRandomProcessorIndex(&Processor);
    if (Index >= RTL_NUMBER_OF(FastRngState))
        return NULL;

    if (FastRngState[Index].Value == 0) {
        Seed = FastRngSeed ^ (UINT64)KeQueryPerformanceCounter(NULL).QuadPart;
        Seed ^= ((UINT64)Index + 1) * HIDDEN_RNG_SEED_MULTIPLIER;
        if (Seed == 0)
            Seed = 0xDEADBEEFCAFEBABEULL;
        FastRngState[Index].Value = Seed;
    }

    return &FastRngState[Index].Value;
}

static __forceinline VOID HiddenRandomReleaseState(_In_ KIRQL OldIrql, _In_ BOOLEAN Raised)
{
    if (Raised)
        KeLowerIrql(OldIrql);
}

VOID HiddenRandomDriverEntry(VOID)
{
    ULONG ProcessorIndex;
    ULONG ProcessorCount = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);

    CryptoRandom(&FastRngSeed, sizeof(FastRngSeed));
    if (FastRngSeed == 0)
        FastRngSeed = 0xDEADBEEFCAFEBABEULL;

    for (ProcessorIndex = 0; ProcessorIndex < ProcessorCount; ++ProcessorIndex) {
        PROCESSOR_NUMBER Processor;
        SIZE_T Index;
        UINT64 Seed;

        if (!NT_SUCCESS(KeGetProcessorNumberFromIndex(ProcessorIndex, &Processor)))
            continue;
        Index = HiddenRandomProcessorIndex(&Processor);
        if (Index >= RTL_NUMBER_OF(FastRngState))
            continue;

        CryptoRandom(&Seed, sizeof(Seed));
        Seed ^= (UINT64)KeQueryPerformanceCounter(NULL).QuadPart;
        Seed ^= ((UINT64)Index + 1) * HIDDEN_RNG_SEED_MULTIPLIER;
        if (Seed == 0)
            Seed = 0xDEADBEEFCAFEBABEULL;
        FastRngState[Index].Value = Seed;
    }
}

_Use_decl_annotations_
UINT64 HiddenFastRandomU64(VOID)
{
    KIRQL OldIrql = PASSIVE_LEVEL;
    BOOLEAN Raised;
    volatile UINT64 *State = HiddenRandomAcquireState(&OldIrql, &Raised);
    UINT64 Result;

    if (State)
        Result = HiddenRandomNext(State);
    else
        CryptoRandom(&Result, sizeof(Result));

    HiddenRandomReleaseState(OldIrql, Raised);
    return Result;
}

_Use_decl_annotations_
VOID HiddenFastRandomBytes(VOID *Buffer, SIZE_T Length)
{
    UINT8 *Output = (UINT8 *)Buffer;
    KIRQL OldIrql = PASSIVE_LEVEL;
    BOOLEAN Raised;
    volatile UINT64 *State = HiddenRandomAcquireState(&OldIrql, &Raised);

    if (!State) {
        CryptoRandom(Buffer, Length);
        HiddenRandomReleaseState(OldIrql, Raised);
        return;
    }

    while (Length >= sizeof(UINT64)) {
        UINT64 Value = HiddenRandomNext(State);
        RtlCopyMemory(Output, &Value, sizeof(Value));
        Output += sizeof(Value);
        Length -= sizeof(Value);
    }

    if (Length) {
        UINT64 Value = HiddenRandomNext(State);
        RtlCopyMemory(Output, &Value, Length);
    }

    HiddenRandomReleaseState(OldIrql, Raised);
}

