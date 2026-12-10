#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <dispatch/dispatch.h>
#include <stdint.h>
#include <string.h>

// Status codes returned to Rust:
// 0 = Approved (or policy available for probe)
// 1 = Denied / cancelled by user
// 2 = Policy unavailable (canEvaluatePolicy returned NO)
// 3 = Timed out waiting for user response
// 4 = Invalid input

static void copy_err(NSError *err, char *err_buf, size_t err_buf_len) {
    if (!err_buf || err_buf_len == 0) {
        return;
    }
    err_buf[0] = '\0';
    if (!err) {
        return;
    }
    NSString *desc = err.localizedDescription ?: @"LocalAuthentication error";
    const char *utf8 = desc.UTF8String;
    if (!utf8) {
        return;
    }
    size_t n = strlen(utf8);
    if (n >= err_buf_len) {
        n = err_buf_len - 1;
    }
    memcpy(err_buf, utf8, n);
    err_buf[n] = '\0';
}

int32_t mcpgear_macos_can_evaluate_auth(char *err_buf, size_t err_buf_len) {
    @autoreleasepool {
        if (err_buf && err_buf_len > 0) {
            err_buf[0] = '\0';
        }
        LAContext *ctx = [[LAContext alloc] init];
        NSError *err = nil;
        BOOL ok = [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err];
        if (!ok) {
            copy_err(err, err_buf, err_buf_len);
            return 2;
        }
        return 0;
    }
}

int32_t mcpgear_macos_evaluate_auth(
    const char *reason_utf8,
    uint64_t timeout_secs,
    char *err_buf,
    size_t err_buf_len
) {
    @autoreleasepool {
        if (err_buf && err_buf_len > 0) {
            err_buf[0] = '\0';
        }
        if (!reason_utf8 || reason_utf8[0] == '\0') {
            return 4;
        }
        NSString *reason = [NSString stringWithUTF8String:reason_utf8];
        if (!reason || reason.length == 0) {
            return 4;
        }

        LAContext *ctx = [[LAContext alloc] init];
        // Force fresh human presence every time (disable Touch ID credential reuse).
        ctx.touchIDAuthenticationAllowableReuseDuration = 0.0;

        NSError *canErr = nil;
        if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&canErr]) {
            copy_err(canErr, err_buf, err_buf_len);
            return 2;
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block BOOL approved = NO;
        __block NSError *evalErr = nil;

        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication
            localizedReason:reason
                      reply:^(BOOL success, NSError *error) {
                          approved = success;
                          evalErr = error;
                          dispatch_semaphore_signal(sem);
                      }];

        uint64_t secs = timeout_secs > 0 ? timeout_secs : 60;
        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(secs * NSEC_PER_SEC));
        long waited = dispatch_semaphore_wait(sem, deadline);
        if (waited != 0) {
            [ctx invalidate];
            return 3;
        }
        if (approved) {
            return 0;
        }
        copy_err(evalErr, err_buf, err_buf_len);
        return 1;
    }
}
