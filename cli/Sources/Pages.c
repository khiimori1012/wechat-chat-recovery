#define __STDC_WANT_LIB_EXT1__ 1
#include "Pages.h"
#include <CommonCrypto/CommonCrypto.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecRandom.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void recovery_zero_bytes(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        memset_s(ptr, len, 0, len);
    }
}

int recovery_mac_key(const uint8_t *key, const uint8_t *salt, uint8_t *out) {
    if (!key || !salt || !out) return 0;
    uint8_t derived_salt[16];
    for (size_t i = 0; i < sizeof derived_salt; i++) derived_salt[i] = salt[i] ^ 0x3a;
    int ok = CCKeyDerivationPBKDF(kCCPBKDF2, (const char *)key, 32, derived_salt,
                                  sizeof derived_salt, kCCPRFHmacAlgSHA512, 2, out, 32) == kCCSuccess;
    recovery_zero_bytes(derived_salt, sizeof derived_salt);
    return ok;
}

int recovery_verify_page(const uint8_t *page, uint32_t number, const uint8_t *mac_key) {
    if (!page || !mac_key || number == 0) return 0;
    size_t start = number == 1 ? 16 : 0;
    uint8_t tag[CC_SHA512_DIGEST_LENGTH];
    uint8_t index[4] = {
        (uint8_t)(number & 0xff),
        (uint8_t)((number >> 8) & 0xff),
        (uint8_t)((number >> 16) & 0xff),
        (uint8_t)((number >> 24) & 0xff)
    };
    CCHmacContext ctx;
    CCHmacInit(&ctx, kCCHmacAlgSHA512, mac_key, 32);
    CCHmacUpdate(&ctx, page + start, 4032 - start);
    CCHmacUpdate(&ctx, index, sizeof index);
    CCHmacFinal(&ctx, tag);
    unsigned diff = 0;
    for (size_t i = 0; i < sizeof tag; i++) diff |= tag[i] ^ page[4032 + i];
    recovery_zero_bytes(tag, sizeof tag);
    recovery_zero_bytes(&ctx, sizeof ctx);
    return diff == 0;
}

int recovery_decode_page(const uint8_t *page, uint32_t number, const uint8_t *key,
                         const uint8_t *mac_key, uint8_t *out) {
    if (!key || !out || !recovery_verify_page(page, number, mac_key)) return 0;
    size_t start = number == 1 ? 16 : 0;
    size_t produced = 0;
    size_t length = 4016 - start;
    if (CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, key, 32, page + 4016, page + start,
                length, out + start, length, &produced) != kCCSuccess || produced != length) {
        return 0;
    }
    if (number == 1) {
        memcpy(out, "SQLite format 3", 16);
        if (out[16] != 0x10 || out[17] != 0 || out[20] != 80) return -2;
    }
    memset(out + 4016, 0, 80);
    return 1;
}

int recovery_encode_page(const uint8_t *plain, uint32_t number, const uint8_t *key,
                         const uint8_t *mac_key, const uint8_t *salt, uint8_t *out) {
    if (!plain || !key || !mac_key || !out || number == 0) return 0;
    if (number == 1) {
        if (!salt) return 0;
        if (memcmp(plain, "SQLite format 3", 16) != 0) return 0;
        if (plain[16] != 0x10 || plain[17] != 0 || plain[20] != 80) return 0;
        memcpy(out, salt, 16);
    }
    uint8_t iv[16];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof iv, iv) != errSecSuccess) {
        recovery_zero_bytes(iv, sizeof iv);
        return 0;
    }
    size_t start = number == 1 ? 16 : 0;
    size_t length = 4016 - start;
    size_t produced = 0;
    if (CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, key, 32, iv, plain + start,
                length, out + start, length, &produced) != kCCSuccess || produced != length) {
        recovery_zero_bytes(iv, sizeof iv);
        recovery_zero_bytes(out, 4096);
        return 0;
    }
    memcpy(out + 4016, iv, sizeof iv);
    uint8_t index[4] = {
        (uint8_t)(number & 0xff),
        (uint8_t)((number >> 8) & 0xff),
        (uint8_t)((number >> 16) & 0xff),
        (uint8_t)((number >> 24) & 0xff)
    };
    CCHmacContext ctx;
    CCHmacInit(&ctx, kCCHmacAlgSHA512, mac_key, 32);
    CCHmacUpdate(&ctx, out + start, 4032 - start);
    CCHmacUpdate(&ctx, index, sizeof index);
    CCHmacFinal(&ctx, out + 4032);
    recovery_zero_bytes(iv, sizeof iv);
    recovery_zero_bytes(&ctx, sizeof ctx);
    return 1;
}

int recovery_is_legacy_sqlcipher3_page(const uint8_t *data, size_t len, const uint8_t *key) {
    if (!data || !key || len < 1024) return 0;
    uint8_t derived_salt[16];
    uint8_t mac_key[32];
    for (size_t i = 0; i < sizeof derived_salt; i++) derived_salt[i] = data[i] ^ 0x3a;
    int derived = CCKeyDerivationPBKDF(kCCPBKDF2, (const char *)key, 32, derived_salt,
                                       sizeof derived_salt, kCCPRFHmacAlgSHA1, 2, mac_key, sizeof mac_key) == kCCSuccess;
    recovery_zero_bytes(derived_salt, sizeof derived_salt);
    if (!derived) return 0;

    static const struct { size_t page_size; size_t hmac_offset; } layouts[] = {
        {1024, 1024 - 32}, /* SQLCipher 3 default: 1024B page, 48B reserve (16 IV + 20 HMAC-SHA1 + 12 pad) */
        {4096, 4096 - 32}, /* SQLCipher 3 with 4096B page, 48B reserve */
        {1024, 1024 - 20}, /* 1024B page, 36B reserve (no pad) */
        {4096, 4096 - 20}  /* 4096B page, 36B reserve (no pad) */
    };
    uint8_t index[4] = {1, 0, 0, 0};
    uint8_t tag[CC_SHA1_DIGEST_LENGTH];
    int matched = 0;
    for (size_t k = 0; k < sizeof layouts / sizeof layouts[0]; k++) {
        if (len < layouts[k].page_size) continue;
        CCHmacContext ctx;
        CCHmacInit(&ctx, kCCHmacAlgSHA1, mac_key, sizeof mac_key);
        CCHmacUpdate(&ctx, data + 16, layouts[k].hmac_offset - 16);
        CCHmacUpdate(&ctx, index, sizeof index);
        CCHmacFinal(&ctx, tag);
        unsigned diff = 0;
        for (size_t i = 0; i < sizeof tag; i++) diff |= tag[i] ^ data[layouts[k].hmac_offset + i];
        recovery_zero_bytes(&ctx, sizeof ctx);
        if (diff == 0) {
            matched = 1;
            break;
        }
    }
    recovery_zero_bytes(tag, sizeof tag);
    recovery_zero_bytes(mac_key, sizeof mac_key);
    return matched;
}

static int has_wechat_bundle_identifier(const char *path) {
    const char *bundle_end = strstr(path, ".app/Contents/MacOS/");
    if (!bundle_end) return 0;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault, (const UInt8 *)path, bundle_end - path + 4, true);
    if (!url) return 0;
    CFDictionaryRef info = CFBundleCopyInfoDictionaryForURL(url);
    CFRelease(url);
    if (!info) return 0;
    CFStringRef identifier = CFDictionaryGetValue(info, kCFBundleIdentifierKey);
    int matches = identifier && CFGetTypeID(identifier) == CFStringGetTypeID() &&
        (CFEqual(identifier, CFSTR("com.tencent.xinWeChat")) ||
         CFStringHasPrefix(identifier, CFSTR("com.tencent.xinWeChat.")));
    CFRelease(info);
    return matches;
}

int recovery_wechat_process_running(void) {
    int byte_count = proc_listallpids(NULL, 0);
    if (byte_count <= 0) return 0;
    size_t capacity = (size_t)byte_count + 64;
    pid_t *pids = (pid_t *)calloc(capacity, sizeof(pid_t));
    if (!pids) return 0;
    int actual = proc_listallpids(pids, (int)(capacity * sizeof(pid_t)));
    if (actual <= 0) {
        free(pids);
        return 0;
    }
    pid_t self_pid = getpid();
    char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
    int found = 0;
    for (int i = 0; i < actual; i++) {
        pid_t pid = pids[i];
        if (pid <= 0 || pid == self_pid) continue;
        int n = proc_pidpath(pid, pathbuf, sizeof pathbuf);
        if (n <= 0) continue;
        if (strstr(pathbuf, "/WeChat.app/") != NULL) {
            found = 1;
            break;
        }
        const char *slash = strrchr(pathbuf, '/');
        const char *base = slash ? slash + 1 : pathbuf;
        if (strcmp(base, "WeChat") == 0 ||
            strcmp(base, "WeChatAppEx") == 0 ||
            strcmp(base, "WeChatHelper") == 0 || has_wechat_bundle_identifier(pathbuf)) {
            found = 1;
            break;
        }
    }
    free(pids);
    return found;
}
