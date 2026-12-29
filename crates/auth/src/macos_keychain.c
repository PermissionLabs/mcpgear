// File-based (login) keychain access for mcpgear's own OAuth token items.
//
// The Data Protection keychain needs an entitlement that only a provisioned Developer ID app can
// carry, so this uses the SecKeychain API. An item created here gets the default access object:
// only the program that created it (by code signature) may decrypt it without a user prompt.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <mach-o/getsect.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

extern int csops(pid_t pid, unsigned int ops, void *addr, size_t size);

// Kernel code-signing flags of this process, or 0 when they cannot be read.
uint32_t mcpgear_code_signing_flags(void) {
    uint32_t flags = 0;
    return csops(getpid(), 0 /* CS_OPS_STATUS */, &flags, sizeof(flags)) == 0 ? flags : 0;
}

// The hash that identifies an ad hoc signed build to the keychain.
int32_t mcpgear_code_hash(uint8_t out[20]) {
    return csops(getpid(), 5 /* CS_OPS_CDHASH */, out, 20);
}

// Whether the main program carries the section that makes dyld ignore DYLD_INSERT_LIBRARIES
// (added by the CLI's build.rs). The kernel sets no flag for it.
int32_t mcpgear_has_restrict_section(void) {
    return getsectbyname("__RESTRICT", "__restrict") != NULL;
}

// Process-wide. When disallowed, a call that would show a dialog fails instead.
int32_t mcpgear_kc_allow_interaction(int32_t allowed) {
    return SecKeychainSetUserInteractionAllowed(allowed ? TRUE : FALSE);
}

// SecKeychainOpen accepts a path that does not exist, and adding an item to such a reference writes
// to the default keychain instead. Asking for the status first rejects it.
static OSStatus open_keychain(const char *path, SecKeychainRef *out) {
    OSStatus rc = SecKeychainOpen(path, out);
    SecKeychainStatus status = 0;
    if (rc == errSecSuccess) rc = SecKeychainGetStatus(*out, &status);
    if (rc != errSecSuccess && *out) {
        CFRelease(*out);
        *out = NULL;
    }
    return rc;
}

int32_t mcpgear_kc_status(const char *path, uint32_t *status) {
    SecKeychainRef kc = NULL;
    OSStatus rc = open_keychain(path, &kc);
    if (rc == errSecSuccess) {
        SecKeychainStatus s = 0;
        rc = SecKeychainGetStatus(kc, &s);
        *status = s;
    }
    if (kc) CFRelease(kc);
    return rc;
}

// Shows the system password dialog if interaction is allowed.
int32_t mcpgear_kc_unlock(const char *path) {
    SecKeychainRef kc = NULL;
    OSStatus rc = open_keychain(path, &kc);
    if (rc == errSecSuccess) {
        rc = SecKeychainUnlock(kc, 0, NULL, FALSE);
        CFRelease(kc);
    }
    return rc;
}

void mcpgear_kc_free(void *data, size_t len) {
    if (data) {
        memset_s(data, len, 0, len);
        free(data);
    }
}

// Returns newline-terminated account names. Reads attributes only, so it never prompts.
int32_t mcpgear_kc_list(const char *path, const char *service, void **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    SecKeychainRef kc = NULL;
    OSStatus rc = open_keychain(path, &kc);
    if (rc != errSecSuccess) return rc;
    CFStringRef svc = CFStringCreateWithCString(NULL, service, kCFStringEncodingUTF8);
    CFArrayRef search = CFArrayCreate(NULL, (const void **)&kc, 1, &kCFTypeArrayCallBacks);
    const void *keys[] = {kSecClass, kSecAttrService, kSecMatchLimit, kSecReturnAttributes,
                          kSecMatchSearchList};
    const void *vals[] = {kSecClassGenericPassword, svc, kSecMatchLimitAll, kCFBooleanTrue, search};
    CFDictionaryRef query = CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    CFTypeRef result = NULL;
    rc = SecItemCopyMatching(query, &result);
    if (rc == errSecItemNotFound) {
        rc = errSecSuccess;
    } else if (rc == errSecSuccess && result) {
        CFMutableStringRef names = CFStringCreateMutable(NULL, 0);
        for (CFIndex i = 0; i < CFArrayGetCount(result); i++) {
            CFStringRef acct =
                CFDictionaryGetValue(CFArrayGetValueAtIndex(result, i), kSecAttrAccount);
            if (acct && CFGetTypeID(acct) == CFStringGetTypeID()) {
                CFStringAppend(names, acct);
                CFStringAppend(names, CFSTR("\n"));
            }
        }
        CFDataRef utf8 =
            CFStringCreateExternalRepresentation(NULL, names, kCFStringEncodingUTF8, '?');
        size_t len = utf8 ? (size_t)CFDataGetLength(utf8) : 0;
        if (len > 0) {
            *out = malloc(len);
            if (*out) {
                memcpy(*out, CFDataGetBytePtr(utf8), len);
                *out_len = len;
            } else {
                rc = errSecAllocate;
            }
        }
        if (utf8) CFRelease(utf8);
        CFRelease(names);
    }
    if (result) CFRelease(result);
    CFRelease(query);
    CFRelease(search);
    CFRelease(svc);
    CFRelease(kc);
    return rc;
}

int32_t mcpgear_kc_read(const char *path, const char *service, const char *account, void **out,
                        size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    SecKeychainRef kc = NULL;
    OSStatus rc = open_keychain(path, &kc);
    if (rc != errSecSuccess) return rc;
    UInt32 len = 0;
    void *data = NULL;
    rc = SecKeychainFindGenericPassword(kc, (UInt32)strlen(service), service,
                                        (UInt32)strlen(account), account, &len, &data, NULL);
    if (rc == errSecSuccess) {
        *out = malloc(len ? len : 1);
        if (*out) {
            memcpy(*out, data, len);
            *out_len = len;
        } else {
            rc = errSecAllocate;
        }
        memset_s(data, len, 0, len);
        SecKeychainItemFreeContent(NULL, data);
    }
    CFRelease(kc);
    return rc;
}

int32_t mcpgear_kc_create(const char *path, const char *service, const char *account,
                          const void *data, size_t len) {
    if (len > UINT32_MAX) return errSecParam;
    SecKeychainRef kc = NULL;
    OSStatus rc = open_keychain(path, &kc);
    if (rc != errSecSuccess) return rc;
    rc = SecKeychainAddGenericPassword(kc, (UInt32)strlen(service), service,
                                       (UInt32)strlen(account), account, (UInt32)len, data, NULL);
    CFRelease(kc);
    return rc;
}

int32_t mcpgear_kc_delete(const char *path, const char *service, const char *account) {
    SecKeychainRef kc = NULL;
    OSStatus rc = open_keychain(path, &kc);
    if (rc != errSecSuccess) return rc;
    SecKeychainItemRef item = NULL;
    rc = SecKeychainFindGenericPassword(kc, (UInt32)strlen(service), service,
                                        (UInt32)strlen(account), account, NULL, NULL, &item);
    if (rc == errSecSuccess) {
        rc = SecKeychainItemDelete(item);
        CFRelease(item);
    }
    CFRelease(kc);
    return rc;
}
