#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <ipifcons.h>
#include <ws2tcpip.h>

/* Persistent filters belong to the provider. Session filters only share its sublayer. */
static GUID provider = {0xf9048ca1,0xf85d,0x42e7,{0xa0,0x5f,0xba,0x75,0x45,0xa1,0xe3,0x39}};
static GUID sublayer = {0xaef30d7b,0x6b47,0x4189,{0x9c,0xa0,0xad,0x48,0xe0,0x11,0xf8,0xe9}};

#define CHECK(call) do { error = (call); if (error != ERROR_SUCCESS) goto done; } while (0)

static DWORD objects(HANDLE engine) {
    FWPM_PROVIDER0 p = {0};
    FWPM_SUBLAYER0 s = {0};
    p.providerKey = provider;
    p.displayData.name = L"OpenWARP";
    p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    DWORD error = FwpmProviderAdd0(engine, &p, NULL);
    if (error && error != FWP_E_ALREADY_EXISTS) return error;
    s.subLayerKey = sublayer;
    s.providerKey = &provider;
    s.displayData.name = L"OpenWARP tunnel protection";
    s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    s.weight = 0xff00;
    error = FwpmSubLayerAdd0(engine, &s, NULL);
    return error == FWP_E_ALREADY_EXISTS ? ERROR_SUCCESS : error;
}

static DWORD remove_layer(HANDLE engine, GUID layer) {
    FWPM_FILTER_ENUM_TEMPLATE0 match = {0};
    FWPM_FILTER0 **items = NULL;
    HANDLE enumeration = NULL;
    UINT32 count = 0;
    DWORD error;
    match.layerKey = layer;
    match.providerKey = &provider;
    match.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
    match.actionMask = 0xffffffff;
    CHECK(FwpmFilterCreateEnumHandle0(engine, &match, &enumeration));
    CHECK(FwpmFilterEnum0(engine, enumeration, 1024, &items, &count));
    for (UINT32 i = 0; i < count; ++i)
        CHECK(FwpmFilterDeleteById0(engine, items[i]->filterId));
done:
    if (items) FwpmFreeMemory0((void **)&items);
    if (enumeration) FwpmFilterDestroyEnumHandle0(engine, enumeration);
    return error;
}

static DWORD remove_persistent(HANDLE engine) {
    const GUID layers[] = {FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                           FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
    for (unsigned i = 0; i < ARRAYSIZE(layers); ++i) {
        DWORD error = remove_layer(engine, layers[i]);
        if (error) return error;
    }
    return ERROR_SUCCESS;
}

static FWPM_FILTER_CONDITION0 number(GUID field, FWP_DATA_TYPE type, UINT32 value) {
    FWPM_FILTER_CONDITION0 c = {0};
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = type;
    if (type == FWP_UINT8) c.conditionValue.uint8 = (UINT8)value;
    else if (type == FWP_UINT16) c.conditionValue.uint16 = (UINT16)value;
    else c.conditionValue.uint32 = value;
    return c;
}

static DWORD rule(HANDLE engine, GUID layer, BOOL persistent, UINT8 weight, FWPM_FILTER_CONDITION0 *conditions, UINT32 count) {
    FWPM_FILTER0 f = {0};
    f.layerKey = layer;
    f.subLayerKey = sublayer;
    f.providerKey = persistent ? &provider : NULL;
    f.flags = persistent ? FWPM_FILTER_FLAG_PERSISTENT : 0;
    f.displayData.name = L"OpenWARP tunnel protection";
    f.action.type = weight ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = weight;
    f.numFilterConditions = count;
    f.filterCondition = conditions;
    return FwpmFilterAdd0(engine, &f, NULL, NULL);
}

static DWORD tailscale_peer_rule(HANDLE engine, GUID layer, GUID interface, UINT64 luid, BOOL v6) {
    FWP_V4_ADDR_AND_MASK ipv4 = {0x64400000, 0xffc00000};
    FWP_V6_ADDR_AND_MASK ipv6 = {{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0}, 48};
    FWPM_FILTER_CONDITION0 c[3] = {
        number(interface, FWP_UINT64, 0),
        number(FWPM_CONDITION_IP_LOCAL_ADDRESS, v6 ? FWP_V6_ADDR_MASK : FWP_V4_ADDR_MASK, 0),
        number(FWPM_CONDITION_IP_REMOTE_ADDRESS, v6 ? FWP_V6_ADDR_MASK : FWP_V4_ADDR_MASK, 0),
    };
    c[0].conditionValue.uint64 = &luid;
    if (v6) {
        c[1].conditionValue.v6AddrMask = &ipv6;
        c[2].conditionValue.v6AddrMask = &ipv6;
    } else {
        c[1].conditionValue.v4AddrMask = &ipv4;
        c[2].conditionValue.v4AddrMask = &ipv4;
    }
    return rule(engine, layer, FALSE, 11, c, ARRAYSIZE(c));
}

static DWORD policy(HANDLE engine, BOOL persistent, UINT64 luid, UINT64 tailscale_luid, UINT32 endpoint4,
                    FWP_BYTE_ARRAY16 *endpoint6, FWP_BYTE_BLOB *helper, FWP_BYTE_BLOB *portal) {
    DWORD error = 0;
    for (int v6 = 0; v6 <= 1; ++v6) {
        GUID layer = v6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        FWPM_FILTER_CONDITION0 c[4] = {0};
        CHECK(rule(engine, layer, persistent, 0, NULL, 0));
        c[0] = number(FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_CONDITION_FLAG_IS_LOOPBACK);
        c[0].matchType = FWP_MATCH_FLAGS_ALL_SET;
        CHECK(rule(engine, layer, persistent, 9, c, 1));

        if (luid) {
            c[0] = number(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, 0);
            c[0].conditionValue.uint64 = &luid;
            CHECK(rule(engine, layer, persistent, 12, c, 1));
        }
        if (tailscale_luid) {
            CHECK(tailscale_peer_rule(engine, layer, FWPM_CONDITION_IP_NEXTHOP_INTERFACE, tailscale_luid, v6));
        }
        c[0] = number(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, 0);
        c[0].conditionValue.byteBlob = helper;
        c[1] = number(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_UDP);
        c[2] = number(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 443);
        c[3] = number(FWPM_CONDITION_IP_REMOTE_ADDRESS, v6 ? FWP_BYTE_ARRAY16_TYPE : FWP_UINT32, endpoint4);
        if (v6) c[3].conditionValue.byteArray16 = endpoint6;
        CHECK(rule(engine, layer, persistent, 10, c, 4));

        c[0] = number(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_UDP);
        c[1] = number(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, v6 ? 546 : 68);
        c[2] = number(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, v6 ? 547 : 67);
        CHECK(rule(engine, layer, persistent, 9, c, 3));
        if (v6) {
            c[0] = number(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_ICMPV6);
            for (int type = 133; type <= 136; ++type) {
                c[1] = number(FWPM_CONDITION_ICMP_TYPE, FWP_UINT16, type);
                CHECK(rule(engine, layer, persistent, 9, c, 2));
            }
        }
        c[0] = number(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, 0);
        c[0].conditionValue.byteBlob = portal;
        c[1] = number(FWPM_CONDITION_INTERFACE_TYPE, FWP_UINT32, IF_TYPE_IEEE80211);
        c[2] = number(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_TCP);
        const UINT16 ports[] = {53,80,443,8000,8080,8443,8843,8880};
        for (unsigned i = 0; i < ARRAYSIZE(ports); ++i) {
            c[3] = number(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, ports[i]);
            CHECK(rule(engine, layer, persistent, 9, c, 4));
        }
        c[2] = number(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_UDP);
        c[3] = number(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 53);
        CHECK(rule(engine, layer, persistent, 9, c, 4));

        layer = v6 ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
        CHECK(rule(engine, layer, persistent, 0, NULL, 0));
        c[0] = number(FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_CONDITION_FLAG_IS_LOOPBACK);
        c[0].matchType = FWP_MATCH_FLAGS_ALL_SET;
        CHECK(rule(engine, layer, persistent, 9, c, 1));
        if (luid) {
            c[0] = number(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, 0);
            c[0].conditionValue.uint64 = &luid;
            CHECK(rule(engine, layer, persistent, 12, c, 1));
        }
        if (tailscale_luid) {
            CHECK(tailscale_peer_rule(engine, layer, FWPM_CONDITION_IP_ARRIVAL_INTERFACE, tailscale_luid, v6));
        }
        c[0] = number(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_UDP);
        c[1] = number(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, v6 ? 546 : 68);
        c[2] = number(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, v6 ? 547 : 67);
        CHECK(rule(engine, layer, persistent, 9, c, 3));
        if (v6) {
            c[0] = number(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, IPPROTO_ICMPV6);
            for (int type = 133; type <= 136; ++type) {
                c[1] = number(FWPM_CONDITION_ICMP_TYPE, FWP_UINT16, type);
                CHECK(rule(engine, layer, persistent, 9, c, 2));
            }
        }
    }
done:
    return error;
}

/* Mode 0 disarms, 1 arms durable protection, 2 protects an adapter, 3 uninstalls. */
DWORD openwarp_policy(int mode, UINT64 luid, UINT64 tailscale_luid, UINT32 v4, FWP_BYTE_ARRAY16 *v6,
                      const wchar_t *helper, const wchar_t *portal, HANDLE *session) {
    HANDLE engine = NULL;
    FWPM_SESSION0 options = {0};
    FWP_BYTE_BLOB *helper_id = NULL, *portal_id = NULL;
    BOOL transaction = FALSE;
    DWORD error;
    if (mode == 2) options.flags = FWPM_SESSION_FLAG_DYNAMIC;
    CHECK(FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &options, &engine));
    CHECK(FwpmTransactionBegin0(engine, 0));
    transaction = TRUE;
    if (mode != 2) {
        CHECK(objects(engine));
        CHECK(remove_persistent(engine));
    }
    if (mode == 3) {
        CHECK(FwpmSubLayerDeleteByKey0(engine, &sublayer));
        CHECK(FwpmProviderDeleteByKey0(engine, &provider));
    } else if (mode) {
        CHECK(FwpmGetAppIdFromFileName0(helper, &helper_id));
        CHECK(FwpmGetAppIdFromFileName0(portal, &portal_id));
        CHECK(policy(engine, mode == 1, luid, mode == 2 ? tailscale_luid : 0, v4, v6, helper_id, portal_id));
    }
    CHECK(FwpmTransactionCommit0(engine));
    transaction = FALSE;
    if (mode == 2) { *session = engine; engine = NULL; }
done:
    if (transaction) FwpmTransactionAbort0(engine);
    if (engine) FwpmEngineClose0(engine);
    if (helper_id) FwpmFreeMemory0((void **)&helper_id);
    if (portal_id) FwpmFreeMemory0((void **)&portal_id);
    return error;
}
