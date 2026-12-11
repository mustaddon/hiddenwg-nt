/* SPDX-License-Identifier: GPL-2.0
 *
 * Copyright (C) 2018-2026 WireGuard LLC. All Rights Reserved.
 */

#include <winsock2.h>
#include <Windows.h>
#include <ws2ipdef.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <sysinfoapi.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <wctype.h>
#include "wireguard.h"

#define MAX_ALLOWED_IPS 64
#define MAX_INTERFACE_ADDRESSES 16

typedef struct
{
    WIREGUARD_INTERFACE Interface;
    WIREGUARD_PEER Peer;
    WIREGUARD_ALLOWED_IP AllowedIPs[MAX_ALLOWED_IPS];
    SOCKADDR_INET Addresses[MAX_INTERFACE_ADDRESSES];
    BYTE AddressPrefixes[MAX_INTERFACE_ADDRESSES];
    DWORD AddressCount;
} EXAMPLE_CONFIGURATION;

static WIREGUARD_CREATE_ADAPTER_FUNC *WireGuardCreateAdapter;
static WIREGUARD_OPEN_ADAPTER_FUNC *WireGuardOpenAdapter;
static WIREGUARD_CLOSE_ADAPTER_FUNC *WireGuardCloseAdapter;
static WIREGUARD_GET_ADAPTER_LUID_FUNC *WireGuardGetAdapterLUID;
static WIREGUARD_GET_RUNNING_DRIVER_VERSION_FUNC *WireGuardGetRunningDriverVersion;
static WIREGUARD_DELETE_DRIVER_FUNC *WireGuardDeleteDriver;
static WIREGUARD_SET_LOGGER_FUNC *WireGuardSetLogger;
static WIREGUARD_SET_ADAPTER_LOGGING_FUNC *WireGuardSetAdapterLogging;
static WIREGUARD_GET_ADAPTER_STATE_FUNC *WireGuardGetAdapterState;
static WIREGUARD_SET_ADAPTER_STATE_FUNC *WireGuardSetAdapterState;
static WIREGUARD_GET_CONFIGURATION_FUNC *WireGuardGetConfiguration;
static WIREGUARD_SET_CONFIGURATION_FUNC *WireGuardSetConfiguration;

static HMODULE
InitializeWireGuardNT(void)
{
    HMODULE WireGuardDll =
        LoadLibraryExW(L"wireguard.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!WireGuardDll)
        return NULL;
#define X(Name) ((*(FARPROC *)&Name = GetProcAddress(WireGuardDll, #Name)) == NULL)
    if (X(WireGuardCreateAdapter) || X(WireGuardOpenAdapter) || X(WireGuardCloseAdapter) ||
        X(WireGuardGetAdapterLUID) || X(WireGuardGetRunningDriverVersion) || X(WireGuardDeleteDriver) ||
        X(WireGuardSetLogger) || X(WireGuardSetAdapterLogging) || X(WireGuardGetAdapterState) ||
        X(WireGuardSetAdapterState) || X(WireGuardGetConfiguration) || X(WireGuardSetConfiguration))
#undef X
    {
        DWORD LastError = GetLastError();
        FreeLibrary(WireGuardDll);
        SetLastError(LastError);
        return NULL;
    }
    return WireGuardDll;
}

static void CALLBACK
ConsoleLogger(_In_ WIREGUARD_LOGGER_LEVEL Level, _In_ DWORD64 Timestamp, _In_z_ const WCHAR *LogLine)
{
    SYSTEMTIME SystemTime;
    FileTimeToSystemTime((FILETIME *)&Timestamp, &SystemTime);
    WCHAR LevelMarker;
    switch (Level)
    {
    case WIREGUARD_LOG_INFO:
        LevelMarker = L'+';
        break;
    case WIREGUARD_LOG_WARN:
        LevelMarker = L'-';
        break;
    case WIREGUARD_LOG_ERR:
        LevelMarker = L'!';
        break;
    default:
        return;
    }
    fwprintf(
        stderr,
        L"%04u-%02u-%02u %02u:%02u:%02u.%04u [%c] %s\n",
        SystemTime.wYear,
        SystemTime.wMonth,
        SystemTime.wDay,
        SystemTime.wHour,
        SystemTime.wMinute,
        SystemTime.wSecond,
        SystemTime.wMilliseconds,
        LevelMarker,
        LogLine);
}

static DWORD64 Now(VOID)
{
    LARGE_INTEGER Timestamp;
    NtQuerySystemTime(&Timestamp);
    return Timestamp.QuadPart;
}

static DWORD
LogError(_In_z_ const WCHAR *Prefix, _In_ DWORD Error)
{
    WCHAR *SystemMessage = NULL, *FormattedMessage = NULL;
    FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_MAX_WIDTH_MASK,
        NULL,
        HRESULT_FROM_SETUPAPI(Error),
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        (void *)&SystemMessage,
        0,
        NULL);
    FormatMessageW(
        FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_ARGUMENT_ARRAY |
            FORMAT_MESSAGE_MAX_WIDTH_MASK,
        SystemMessage ? L"%1: %3(Code 0x%2!08X!)" : L"%1: Code 0x%2!08X!",
        0,
        0,
        (void *)&FormattedMessage,
        0,
        (va_list *)(DWORD_PTR[]){ (DWORD_PTR)Prefix, (DWORD_PTR)Error, (DWORD_PTR)SystemMessage });
    if (FormattedMessage)
        ConsoleLogger(WIREGUARD_LOG_ERR, Now(), FormattedMessage);
    LocalFree(FormattedMessage);
    LocalFree(SystemMessage);
    return Error;
}

static DWORD
LogLastError(_In_z_ const WCHAR *Prefix)
{
    DWORD LastError = GetLastError();
    LogError(Prefix, LastError);
    SetLastError(LastError);
    return LastError;
}

static void
Log(_In_ WIREGUARD_LOGGER_LEVEL Level, _In_z_ const WCHAR *Format, ...)
{
    WCHAR LogLine[0x200];
    va_list args;
    va_start(args, Format);
    _vsnwprintf_s(LogLine, _countof(LogLine), _TRUNCATE, Format, args);
    va_end(args);
    ConsoleLogger(Level, Now(), LogLine);
}

_Must_inspect_result_
_Return_type_success_(return != FALSE)
static BOOL
GenerateKeyPair(
    _Out_writes_bytes_all_(WIREGUARD_KEY_LENGTH) BYTE PublicKey[WIREGUARD_KEY_LENGTH],
    _Out_writes_bytes_all_(WIREGUARD_KEY_LENGTH) BYTE PrivateKey[WIREGUARD_KEY_LENGTH])
{
    BCRYPT_ALG_HANDLE Algorithm;
    BCRYPT_KEY_HANDLE Key;
    NTSTATUS Status;
    struct
    {
        BCRYPT_ECCKEY_BLOB Header;
        BYTE Public[32];
        BYTE Unused[32];
        BYTE Private[32];
    } ExportedKey;
    ULONG Bytes;

    Status = BCryptOpenAlgorithmProvider(&Algorithm, BCRYPT_ECDH_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(Status))
        goto out;

    Status = BCryptSetProperty(
        Algorithm, BCRYPT_ECC_CURVE_NAME, (PUCHAR)BCRYPT_ECC_CURVE_25519, sizeof(BCRYPT_ECC_CURVE_25519), 0);
    if (!NT_SUCCESS(Status))
        goto cleanupProvider;

    Status = BCryptGenerateKeyPair(Algorithm, &Key, 255, 0);
    if (!NT_SUCCESS(Status))
        goto cleanupProvider;

    Status = BCryptFinalizeKeyPair(Key, 0);
    if (!NT_SUCCESS(Status))
        goto cleanupKey;

    Status = BCryptExportKey(Key, NULL, BCRYPT_ECCPRIVATE_BLOB, (PUCHAR)&ExportedKey, sizeof(ExportedKey), &Bytes, 0);
    if (!NT_SUCCESS(Status))
        goto cleanupKey;

    memcpy(PublicKey, ExportedKey.Public, WIREGUARD_KEY_LENGTH);
    memcpy(PrivateKey, ExportedKey.Private, WIREGUARD_KEY_LENGTH);
    SecureZeroMemory(&ExportedKey, sizeof(ExportedKey));

cleanupKey:
    BCryptDestroyKey(Key);
cleanupProvider:
    BCryptCloseAlgorithmProvider(Algorithm, 0);
out:
    SetLastError(RtlNtStatusToDosError(Status));
    return NT_SUCCESS(Status);
}

static HANDLE QuitEvent;

static BOOL WINAPI
CtrlHandler(_In_ DWORD CtrlType)
{
    switch (CtrlType)
    {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        Log(WIREGUARD_LOG_INFO, L"Cleaning up and shutting down");
        SetEvent(QuitEvent);
        return TRUE;
    }
    return FALSE;
}

_Return_type_success_(return != FALSE)
static BOOL
TalkToDemoServer(
    _In_reads_bytes_(InputLength) const CHAR *Input,
    _In_ DWORD InputLength,
    _Out_writes_bytes_(*OutputLength) CHAR *Output,
    _Inout_ DWORD *OutputLength,
    _Out_ SOCKADDR_INET *ResolvedDemoServer)
{
    SOCKET Socket = INVALID_SOCKET;
    ADDRINFOW Hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_protocol = IPPROTO_TCP }, *Resolution;
    BOOL Ret = FALSE;

    if (GetAddrInfoW(L"demo.wireguard.com", L"42912", &Hints, &Resolution))
        return FALSE;
    for (ADDRINFOW *Candidate = Resolution; Candidate; Candidate = Candidate->ai_next)
    {
        if (Candidate->ai_family != AF_INET && Candidate->ai_family != AF_INET6)
            continue;
        Socket = socket(Candidate->ai_family, Candidate->ai_socktype, Candidate->ai_protocol);
        if (Socket == INVALID_SOCKET)
            goto cleanupResolution;
        if (connect(Socket, Candidate->ai_addr, (int)Candidate->ai_addrlen) == SOCKET_ERROR)
        {
            closesocket(Socket);
            Socket = INVALID_SOCKET;
            continue;
        }
        memcpy(ResolvedDemoServer, Candidate->ai_addr, Candidate->ai_addrlen);
        break;
    }
    if (Socket == INVALID_SOCKET)
        goto cleanupResolution;
    if (send(Socket, Input, InputLength, 0) == SOCKET_ERROR)
        goto cleanupSocket;
    if ((*OutputLength = recv(Socket, Output, *OutputLength, 0)) == SOCKET_ERROR)
        goto cleanupSocket;
    Ret = TRUE;
cleanupSocket:
    closesocket(Socket);
cleanupResolution:
    FreeAddrInfoW(Resolution);
    return Ret;
}

static WCHAR *Trim(WCHAR *Text)
{
    while (iswspace(*Text))
        ++Text;
    WCHAR *End = Text + wcslen(Text);
    while (End > Text && iswspace(End[-1]))
        *--End = L'\0';
    return Text;
}

static BOOL ParseKey(_In_z_ const WCHAR *Text, _Out_writes_bytes_(WIREGUARD_KEY_LENGTH) BYTE *Key)
{
    CHAR Encoded[128];
    if (WideCharToMultiByte(CP_UTF8, 0, Text, -1, Encoded, sizeof(Encoded), NULL, NULL) <= 0)
        return FALSE;
    DWORD Bytes = WIREGUARD_KEY_LENGTH;
    return CryptStringToBinaryA(Encoded, 0, CRYPT_STRING_BASE64, Key, &Bytes, NULL, NULL) &&
           Bytes == WIREGUARD_KEY_LENGTH;
}

static BOOL ParseNetworkAddress(_In_z_ WCHAR *Text, _Out_ SOCKADDR_INET *Address, _Out_ BYTE *Cidr)
{
    WCHAR *Slash = wcschr(Text, L'/');
    if (!Slash)
        return FALSE;
    *Slash++ = L'\0';
    WCHAR *End;
    unsigned long Prefix = wcstoul(Slash, &End, 10);
    if (End == Slash || *End || Prefix > 128)
        return FALSE;

    memset(Address, 0, sizeof(*Address));
    if (InetPtonW(AF_INET, Text, &Address->Ipv4.sin_addr) == 1 && Prefix <= 32)
    {
        Address->Ipv4.sin_family = AF_INET;
        *Cidr = (BYTE)Prefix;
        return TRUE;
    }
    if (InetPtonW(AF_INET6, Text, &Address->Ipv6.sin6_addr) == 1)
    {
        Address->Ipv6.sin6_family = AF_INET6;
        *Cidr = (BYTE)Prefix;
        return TRUE;
    }
    return FALSE;
}

static BOOL AddAllowedIPs(_Inout_ EXAMPLE_CONFIGURATION *Config, _In_z_ WCHAR *Value)
{
    WCHAR *Context = NULL;
    for (WCHAR *Token = wcstok_s(Value, L",", &Context); Token; Token = wcstok_s(NULL, L",", &Context))
    {
        if (Config->Peer.AllowedIPsCount >= MAX_ALLOWED_IPS)
            return FALSE;
        SOCKADDR_INET Address;
        BYTE Cidr;
        if (!ParseNetworkAddress(Trim(Token), &Address, &Cidr))
            return FALSE;
        WIREGUARD_ALLOWED_IP *AllowedIP = &Config->AllowedIPs[Config->Peer.AllowedIPsCount++];
        AllowedIP->AddressFamily = Address.si_family;
        AllowedIP->Cidr = Cidr;
        if (Address.si_family == AF_INET)
            AllowedIP->Address.V4 = Address.Ipv4.sin_addr;
        else
            AllowedIP->Address.V6 = Address.Ipv6.sin6_addr;
    }
    return Config->Peer.AllowedIPsCount != 0;
}

static BOOL AddInterfaceAddresses(_Inout_ EXAMPLE_CONFIGURATION *Config, _In_z_ WCHAR *Value)
{
    WCHAR *Context = NULL;
    for (WCHAR *Token = wcstok_s(Value, L",", &Context); Token; Token = wcstok_s(NULL, L",", &Context))
    {
        if (Config->AddressCount >= MAX_INTERFACE_ADDRESSES)
            return FALSE;
        SOCKADDR_INET Address;
        BYTE Cidr;
        if (!ParseNetworkAddress(Trim(Token), &Address, &Cidr))
            return FALSE;
        Config->Addresses[Config->AddressCount] = Address;
        Config->AddressPrefixes[Config->AddressCount++] = Cidr;
    }
    return Config->AddressCount != 0;
}

static BOOL ParseEndpoint(_In_z_ const WCHAR *Value, _Out_ SOCKADDR_INET *Endpoint)
{
    WCHAR Host[256], Port[16];
    const WCHAR *HostStart = Value, *HostEnd, *PortStart;
    if (*Value == L'[')
    {
        HostStart = Value + 1;
        HostEnd = wcschr(HostStart, L']');
        if (!HostEnd || HostEnd[1] != L':')
            return FALSE;
        PortStart = HostEnd + 2;
    }
    else
    {
        HostEnd = wcsrchr(Value, L':');
        if (!HostEnd)
            return FALSE;
        PortStart = HostEnd + 1;
    }
    size_t HostLength = (size_t)(HostEnd - HostStart), PortLength = wcslen(PortStart);
    if (!HostLength || HostLength >= _countof(Host) || !PortLength || PortLength >= _countof(Port))
        return FALSE;
    wmemcpy(Host, HostStart, HostLength);
    Host[HostLength] = L'\0';
    wcscpy_s(Port, _countof(Port), PortStart);
    WCHAR *End;
    unsigned long PortNumber = wcstoul(Port, &End, 10);
    if (*End || PortNumber == 0 || PortNumber > 65535)
        return FALSE;

    ADDRINFOW Hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_DGRAM, .ai_protocol = IPPROTO_UDP }, *Resolution;
    if (GetAddrInfoW(Host, Port, &Hints, &Resolution))
        return FALSE;
    BOOL Found = FALSE;
    for (ADDRINFOW *Candidate = Resolution; Candidate; Candidate = Candidate->ai_next)
    {
        if (Candidate->ai_family == AF_INET || Candidate->ai_family == AF_INET6)
        {
            memset(Endpoint, 0, sizeof(*Endpoint));
            memcpy(Endpoint, Candidate->ai_addr, Candidate->ai_addrlen);
            Found = TRUE;
            break;
        }
    }
    FreeAddrInfoW(Resolution);
    return Found;
}

static BOOL LoadConfiguration(_In_z_ const WCHAR *Path, _Out_ EXAMPLE_CONFIGURATION *Config)
{
    FILE *File;
    if (_wfopen_s(&File, Path, L"rt, ccs=UTF-8"))
    {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    enum { SECTION_NONE, SECTION_INTERFACE, SECTION_PEER } Section = SECTION_NONE;
    BOOL SawInterface = FALSE, SawPeer = FALSE, Valid = TRUE;
    WCHAR Line[1024];
    memset(Config, 0, sizeof(*Config));
    while (fgetws(Line, _countof(Line), File))
    {
        WCHAR *Comment = wcschr(Line, L'#');
        if (Comment)
            *Comment = L'\0';
        WCHAR *Text = Trim(Line);
        if (!*Text)
            continue;
        if (*Text == L'[')
        {
            WCHAR *Close = wcschr(Text, L']');
            if (!Close || Close[1] != L'\0')
            {
                Valid = FALSE;
                break;
            }
            *Close = L'\0';
            if (!_wcsicmp(Text + 1, L"Interface"))
            {
                if (SawInterface)
                {
                    Valid = FALSE;
                    break;
                }
                SawInterface = TRUE;
                Section = SECTION_INTERFACE;
            }
            else if (!_wcsicmp(Text + 1, L"Peer"))
            {
                if (SawPeer)
                {
                    Valid = FALSE;
                    break;
                }
                SawPeer = TRUE;
                Section = SECTION_PEER;
            }
            else
                Section = SECTION_NONE;
            continue;
        }

        WCHAR *Equals = wcschr(Text, L'=');
        if (!Equals)
        {
            Valid = FALSE;
            break;
        }
        *Equals++ = L'\0';
        WCHAR *Key = Trim(Text), *Value = Trim(Equals);
        if (Section == SECTION_INTERFACE)
        {
            if (!_wcsicmp(Key, L"PrivateKey"))
            {
                if (!ParseKey(Value, Config->Interface.PrivateKey))
                    Valid = FALSE;
                else
                    Config->Interface.Flags |= WIREGUARD_INTERFACE_HAS_PRIVATE_KEY;
            }
            else if (!_wcsicmp(Key, L"ListenPort"))
            {
                WCHAR *End;
                unsigned long Port = wcstoul(Value, &End, 10);
                if (End == Value || *End || Port > 65535)
                    Valid = FALSE;
                else
                {
                    Config->Interface.ListenPort = (WORD)Port;
                    Config->Interface.Flags |= WIREGUARD_INTERFACE_HAS_LISTEN_PORT;
                }
            }
            else if (!_wcsicmp(Key, L"Address") && !AddInterfaceAddresses(Config, Value))
                Valid = FALSE;
        }
        else if (Section == SECTION_PEER)
        {
            if (!_wcsicmp(Key, L"PublicKey"))
            {
                if (!ParseKey(Value, Config->Peer.PublicKey))
                    Valid = FALSE;
                else
                    Config->Peer.Flags |= WIREGUARD_PEER_HAS_PUBLIC_KEY;
            }
            else if (!_wcsicmp(Key, L"PresharedKey"))
            {
                if (!_wcsicmp(Value, L"(none)"))
                {
                    SecureZeroMemory(Config->Peer.PresharedKey, sizeof(Config->Peer.PresharedKey));
                    Config->Peer.Flags &= ~WIREGUARD_PEER_HAS_PRESHARED_KEY;
                }
                else if (!ParseKey(Value, Config->Peer.PresharedKey))
                    Valid = FALSE;
                else
                    Config->Peer.Flags |= WIREGUARD_PEER_HAS_PRESHARED_KEY;
            }
            else if (!_wcsicmp(Key, L"Endpoint"))
            {
                if (!ParseEndpoint(Value, &Config->Peer.Endpoint))
                    Valid = FALSE;
                else
                    Config->Peer.Flags |= WIREGUARD_PEER_HAS_ENDPOINT;
            }
            else if (!_wcsicmp(Key, L"AllowedIPs") && !AddAllowedIPs(Config, Value))
                Valid = FALSE;
            else if (!_wcsicmp(Key, L"PersistentKeepalive"))
            {
                unsigned long Keepalive = 0;
                if (_wcsicmp(Value, L"off"))
                {
                    WCHAR *End;
                    Keepalive = wcstoul(Value, &End, 10);
                    if (End == Value || *End || Keepalive > 65535)
                        Valid = FALSE;
                }
                if (Valid)
                {
                    Config->Peer.PersistentKeepalive = (WORD)Keepalive;
                    Config->Peer.Flags |= WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE;
                }
            }
        }
        if (!Valid)
            break;
    }
    if (ferror(File))
        Valid = FALSE;
    fclose(File);
    if (!Valid || !SawInterface || !SawPeer ||
        !(Config->Interface.Flags & WIREGUARD_INTERFACE_HAS_PRIVATE_KEY) || !Config->AddressCount ||
        !(Config->Peer.Flags & WIREGUARD_PEER_HAS_PUBLIC_KEY) ||
        !(Config->Peer.Flags & WIREGUARD_PEER_HAS_ENDPOINT) || !Config->Peer.AllowedIPsCount)
    {
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    Config->Interface.Flags |= WIREGUARD_INTERFACE_REPLACE_PEERS;
    Config->Interface.PeersCount = 1;
    Config->Peer.Flags |= WIREGUARD_PEER_REPLACE_ALLOWED_IPS;
    return TRUE;
}

int __cdecl wmain(int argc, WCHAR **argv)
{
    if (argc > 2)
    {
        fwprintf(stderr, L"Usage: example.exe [path-to-config.conf]\n");
        return ERROR_INVALID_PARAMETER;
    }
    BOOL UseConfigFile = argc == 2;
    EXAMPLE_CONFIGURATION Config = { 0 };
    WSADATA WsaData;
    DWORD LastError = WSAStartup(MAKEWORD(2, 2), &WsaData);
    if (LastError)
        return LogError(L"Failed to initialize Winsock", LastError);
    if (UseConfigFile && !LoadConfiguration(argv[1], &Config))
    {
        LastError = LogLastError(L"Failed to load configuration file");
        goto cleanupWinsock;
    }
    HMODULE WireGuard = InitializeWireGuardNT();
    if (!WireGuard)
    {
        LastError = LogError(L"Failed to initialize WireGuardNT", GetLastError());
        goto cleanupWinsock;
    }
    WireGuardSetLogger(ConsoleLogger);
    Log(WIREGUARD_LOG_INFO, L"WireGuardNT library loaded");

    DWORD Bytes;
    if (!UseConfigFile)
    {
        Config.Interface.Flags = WIREGUARD_INTERFACE_HAS_PRIVATE_KEY;
        Config.Interface.PeersCount = 1;
        Config.Peer.Flags = WIREGUARD_PEER_HAS_PUBLIC_KEY | WIREGUARD_PEER_HAS_ENDPOINT;
        Config.Peer.AllowedIPsCount = 1;
        Config.AllowedIPs[0].AddressFamily = AF_INET;

        Log(WIREGUARD_LOG_INFO, L"Generating keypair");
        BYTE PublicKey[WIREGUARD_KEY_LENGTH];
        if (!GenerateKeyPair(PublicKey, Config.Interface.PrivateKey))
        {
            LastError = LogError(L"Failed to generate keypair", GetLastError());
            goto cleanupWireGuard;
        }
        CHAR PublicKeyString[46] = { 0 };
        Bytes = sizeof(PublicKeyString);
        CryptBinaryToStringA(
            PublicKey, sizeof(PublicKey), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCR, PublicKeyString, &Bytes);
        CHAR ServerResponse[256] = { 0 };
        Log(WIREGUARD_LOG_INFO, L"Talking to demo server");
        Bytes = sizeof(ServerResponse) - 1;
        if (!TalkToDemoServer(
                PublicKeyString, (DWORD)strlen(PublicKeyString), ServerResponse, &Bytes, &Config.Peer.Endpoint))
        {
            LastError = LogError(L"Failed to talk to demo server", GetLastError());
            goto cleanupWireGuard;
        }

        CHAR *Colon1 = strchr(ServerResponse, ':');
        CHAR *Colon2 = Colon1 ? strchr(Colon1 + 1, ':') : NULL;
        CHAR *Colon3 = Colon2 ? strchr(Colon2 + 1, ':') : NULL;
        if (!Colon1 || !Colon2 || !Colon3)
        {
            LastError = LogError(L"Failed to parse demo server response", ERROR_UNDEFINED_CHARACTER);
            goto cleanupWireGuard;
        }
        if (Bytes && ServerResponse[--Bytes] == '\n')
            ServerResponse[Bytes] = '\0';
        *Colon1 = *Colon2 = *Colon3 = '\0';

        Bytes = sizeof(Config.Peer.PublicKey);
        if (strcmp(ServerResponse, "OK") ||
            InetPtonA(AF_INET, Colon3 + 1, &Config.Addresses[0].Ipv4.sin_addr) != 1 ||
            !CryptStringToBinaryA(Colon1 + 1, 0, CRYPT_STRING_BASE64, Config.Peer.PublicKey, &Bytes, NULL, NULL))
        {
            LastError = LogError(L"Failed to parse demo server response", ERROR_UNDEFINED_CHARACTER);
            goto cleanupWireGuard;
        }
        Config.Addresses[0].Ipv4.sin_family = AF_INET;
        Config.AddressPrefixes[0] = 24; /* This is a /24 network. */
        Config.AddressCount = 1;
        if (Config.Peer.Endpoint.si_family == AF_INET)
            Config.Peer.Endpoint.Ipv4.sin_port = htons((u_short)atoi(Colon2 + 1));
        else if (Config.Peer.Endpoint.si_family == AF_INET6)
            Config.Peer.Endpoint.Ipv6.sin6_port = htons((u_short)atoi(Colon2 + 1));
    }

    QuitEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!QuitEvent)
    {
        LastError = LogError(L"Failed to create event", GetLastError());
        goto cleanupWireGuard;
    }
    if (!SetConsoleCtrlHandler(CtrlHandler, TRUE))
    {
        LastError = LogError(L"Failed to set console handler", GetLastError());
        goto cleanupQuit;
    }

    GUID ExampleGuid = { 0xdeadc001, 0xbeef, 0xbabe, { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };
    WIREGUARD_ADAPTER_HANDLE Adapter = WireGuardCreateAdapter(L"Demo", L"Example", &ExampleGuid);
    if (!Adapter)
    {
        LastError = GetLastError();
        LogError(L"Failed to create adapter", LastError);
        goto cleanupQuit;
    }

    if (!WireGuardSetAdapterLogging(Adapter, WIREGUARD_ADAPTER_LOG_ON))
        LogError(L"Failed to enable adapter logging", GetLastError());

    DWORD Version = WireGuardGetRunningDriverVersion();
    Log(WIREGUARD_LOG_INFO, L"WireGuardNT v%u.%u loaded", (Version >> 16) & 0xff, (Version >> 0) & 0xff);

    MIB_UNICASTIPADDRESS_ROW AddressRows[MAX_INTERFACE_ADDRESSES];
    NET_LUID AdapterLuid;
    WireGuardGetAdapterLUID(Adapter, &AdapterLuid);
    for (DWORD i = 0; i < Config.AddressCount; ++i)
    {
        InitializeUnicastIpAddressEntry(&AddressRows[i]);
        AddressRows[i].InterfaceLuid = AdapterLuid;
        AddressRows[i].Address = Config.Addresses[i];
        AddressRows[i].OnLinkPrefixLength = Config.AddressPrefixes[i];
        AddressRows[i].DadState = IpDadStatePreferred;
        LastError = CreateUnicastIpAddressEntry(&AddressRows[i]);
        if (LastError != ERROR_SUCCESS && LastError != ERROR_OBJECT_ALREADY_EXISTS)
        {
            LogError(L"Failed to set IP address", LastError);
            goto cleanupAdapter;
        }
    }
    for (DWORD i = 0; i < Config.Peer.AllowedIPsCount; ++i)
    {
        WIREGUARD_ALLOWED_IP *AllowedIP = &Config.AllowedIPs[i];
        MIB_IPFORWARD_ROW2 Route = { 0 };
        InitializeIpForwardEntry(&Route);
        Route.InterfaceLuid = AdapterLuid;
        Route.DestinationPrefix.Prefix.si_family = AllowedIP->AddressFamily;
        Route.DestinationPrefix.PrefixLength = AllowedIP->Cidr;
        Route.NextHop.si_family = AllowedIP->AddressFamily;
        if (AllowedIP->AddressFamily == AF_INET)
            Route.DestinationPrefix.Prefix.Ipv4.sin_addr = AllowedIP->Address.V4;
        else
            Route.DestinationPrefix.Prefix.Ipv6.sin6_addr = AllowedIP->Address.V6;
        Route.Metric = 0;
        LastError = CreateIpForwardEntry2(&Route);
        if (LastError != ERROR_SUCCESS && LastError != ERROR_OBJECT_ALREADY_EXISTS)
        {
            LogError(L"Failed to set route", LastError);
            goto cleanupAdapter;
        }
    }
    for (DWORD FamilyIndex = 0; FamilyIndex < 2; ++FamilyIndex)
    {
        ADDRESS_FAMILY Family = FamilyIndex ? AF_INET6 : AF_INET;
        BOOL HasFamily = FALSE;
        for (DWORD i = 0; i < Config.AddressCount; ++i)
            HasFamily |= Config.Addresses[i].si_family == Family;
        for (DWORD i = 0; i < Config.Peer.AllowedIPsCount; ++i)
            HasFamily |= Config.AllowedIPs[i].AddressFamily == Family;
        if (!HasFamily)
            continue;
        MIB_IPINTERFACE_ROW IpInterface = { 0 };
        InitializeIpInterfaceEntry(&IpInterface);
        IpInterface.InterfaceLuid = AdapterLuid;
        IpInterface.Family = Family;
        LastError = GetIpInterfaceEntry(&IpInterface);
        if (LastError != ERROR_SUCCESS)
        {
            LogError(L"Failed to get IP interface", LastError);
            goto cleanupAdapter;
        }
        IpInterface.UseAutomaticMetric = FALSE;
        IpInterface.Metric = 0;
        IpInterface.NlMtu = 1420;
        IpInterface.SitePrefixLength = 0;
        LastError = SetIpInterfaceEntry(&IpInterface);
        if (LastError != ERROR_SUCCESS)
        {
            LogError(L"Failed to set metric and MTU", LastError);
            goto cleanupAdapter;
        }
    }

    Log(WIREGUARD_LOG_INFO, L"Setting configuration and adapter up");
    DWORD ConfigurationBytes = (DWORD)(offsetof(EXAMPLE_CONFIGURATION, AllowedIPs) +
                                       Config.Peer.AllowedIPsCount * sizeof(WIREGUARD_ALLOWED_IP));
    if (!WireGuardSetConfiguration(Adapter, &Config.Interface, ConfigurationBytes) ||
        !WireGuardSetAdapterState(Adapter, WIREGUARD_ADAPTER_STATE_UP))
    {
        LastError = LogError(L"Failed to set configuration and adapter up", GetLastError());
        goto cleanupAdapter;
    }

    do
    {
        Bytes = sizeof(Config);
        if (!WireGuardGetConfiguration(Adapter, &Config.Interface, &Bytes) || !Config.Interface.PeersCount)
        {
            LastError = LogError(L"Failed to get configuration", GetLastError());
            goto cleanupAdapter;
        }
        DWORD64 Timestamp = Now();
        SYSTEMTIME SystemTime;
        FileTimeToSystemTime((FILETIME *)&Timestamp, &SystemTime);
        fwprintf(
            stderr,
            L"%04u-%02u-%02u %02u:%02u:%02u.%04u [#] RX: %llu, TX: %llu\r",
            SystemTime.wYear,
            SystemTime.wMonth,
            SystemTime.wDay,
            SystemTime.wHour,
            SystemTime.wMinute,
            SystemTime.wSecond,
            SystemTime.wMilliseconds,
            Config.Peer.RxBytes,
            Config.Peer.TxBytes);
    } while (WaitForSingleObject(QuitEvent, 1000) == WAIT_TIMEOUT);

cleanupAdapter:
    WireGuardCloseAdapter(Adapter);
cleanupQuit:
    SetConsoleCtrlHandler(CtrlHandler, FALSE);
    CloseHandle(QuitEvent);
cleanupWireGuard:
    FreeLibrary(WireGuard);
cleanupWinsock:
    WSACleanup();
    return LastError;
}
