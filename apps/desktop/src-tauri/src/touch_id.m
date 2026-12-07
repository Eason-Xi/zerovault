#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

enum {
    ZVUnavailable = -91001,
    ZVNotEnrolled = -91002,
    ZVLockout = -91003,
    ZVChanged = -91004,
};

static LAContext *context(BOOL interactive) {
    LAContext *ctx = [[LAContext alloc] init];
    ctx.interactionNotAllowed = !interactive;
    ctx.localizedFallbackTitle = @"";
    ctx.localizedCancelTitle = @"使用主密码";
    ctx.localizedReason = @"解锁 ZeroVault 本机密码库";
    ctx.touchIDAuthenticationAllowableReuseDuration = 0;
    return ctx;
}

static OSStatus laStatus(NSError *error) {
    switch (error.code) {
        case LAErrorBiometryNotEnrolled: return ZVNotEnrolled;
        case LAErrorBiometryLockout: return ZVLockout;
        case LAErrorBiometryNotAvailable: return ZVUnavailable;
        case LAErrorUserCancel:
        case LAErrorSystemCancel:
        case LAErrorAppCancel:
        case LAErrorUserFallback: return errSecUserCanceled;
        default: return errSecAuthFailed;
    }
}

static OSStatus available(LAContext *ctx) {
    NSError *error = nil;
    BOOL ok = [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error];
    if (!ok) return laStatus(error);
    if (@available(macOS 10.13.2, *)) {
        return ctx.biometryType == LABiometryTypeTouchID ? errSecSuccess : ZVUnavailable;
    }
    return ZVUnavailable;
}

// 系统提供的不透明录入状态，用于区分需要重新开启和可重试。解封权限始终由 ACL 决定。
static NSData *enrollmentState(LAContext *ctx) {
    if (@available(macOS 15.0, *)) return ctx.domainState.biometry.stateHash;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return ctx.evaluatedPolicyDomainState;
#pragma clang diagnostic pop
}

// 显式限定应用私有访问组，避免默认访问组因签名配置变化而扩大。
static NSString *appAccessGroup(void) {
    SecTaskRef task = SecTaskCreateFromSelf(NULL);
    if (!task) return nil;
    id group = CFBridgingRelease(SecTaskCopyValueForEntitlement(
        task, CFSTR("com.apple.application-identifier"), NULL));
    CFRelease(task);
    NSString *bundle = NSBundle.mainBundle.bundleIdentifier;
    if (![group isKindOfClass:NSString.class] || !bundle.length) return nil;
    NSRange separator = [group rangeOfString:@"."];
    if (separator.location == NSNotFound || separator.location == 0
        || ![[group substringFromIndex:NSMaxRange(separator)] isEqualToString:bundle]) return nil;
    return group;
}

static NSMutableDictionary *query(const char *scope, LAContext *ctx) {
    if (@available(macOS 10.15, *)) {
        NSString *group = appAccessGroup();
        if (!group) return nil;
        return [@{
            (__bridge id)kSecAttrAccessGroup: group,
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: @"app.zerovault.desktop.touch-id.v1",
            (__bridge id)kSecAttrAccount: @(scope),
            (__bridge id)kSecUseDataProtectionKeychain: @YES,
            (__bridge id)kSecAttrSynchronizable: @NO,
            (__bridge id)kSecUseAuthenticationContext: ctx,
        } mutableCopy];
    }
    return nil;
}

static OSStatus attributes(const char *scope, NSData **state) {
    LAContext *ctx = context(NO);
    NSMutableDictionary *q = query(scope, ctx);
    if (!q) return errSecMissingEntitlement;
    q[(__bridge id)kSecReturnAttributes] = @YES;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
    if (result) {
        NSDictionary *attrs = CFBridgingRelease(result);
        *state = attrs[(__bridge id)kSecAttrGeneric];
    }
    return status;
}

OSStatus zv_touch_status(const char *scope, bool *configured) {
    @autoreleasepool {
        NSData *saved = nil;
        OSStatus status = attributes(scope, &saved);
        // 系统可能对受保护条目的属性查询也要求交互。这里只显示可尝试的入口，
        // 后续必须由交互式 SecItemCopyMatching 成功通过当前指纹集合 ACL 才能读取。
        BOOL metadataAvailable = status == errSecSuccess;
        *configured = metadataAvailable || status == errSecInteractionNotAllowed;
        if (!*configured && status != errSecItemNotFound) return status;
        LAContext *ctx = context(NO);
        status = available(ctx);
        if (status != errSecSuccess) return status;
        if (metadataAvailable && ![saved isEqualToData:enrollmentState(ctx)]) return ZVChanged;
        return errSecSuccess;
    }
}

// 开启时先要求一次独立的系统指纹验证，再由 Rust 确认账户和会话仍有效。
OSStatus zv_touch_authorize(void **authorization) {
    @autoreleasepool {
        if (!appAccessGroup()) return errSecMissingEntitlement;
        LAContext *ctx = context(YES);
        OSStatus status = available(ctx);
        if (status != errSecSuccess) return status;
        NSData *before = enrollmentState(ctx);
        if (before.length == 0) return ZVUnavailable;
        dispatch_semaphore_t signal = dispatch_semaphore_create(0);
        __block OSStatus outcome = errSecAuthFailed;
        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
            localizedReason:@"为 ZeroVault 本机密码库开启 Touch ID"
            reply:^(BOOL success, NSError *error) {
                outcome = success ? errSecSuccess : laStatus(error);
                dispatch_semaphore_signal(signal);
            }];
        dispatch_semaphore_wait(signal, DISPATCH_TIME_FOREVER);
        if (outcome == errSecSuccess) {
            if (![before isEqualToData:enrollmentState(ctx)]) return ZVChanged;
            *authorization = (__bridge_retained void *)before;
        }
        [ctx invalidate];
        return outcome;
    }
}

void zv_touch_release(void *authorization) {
    if (authorization) CFRelease(authorization);
}

OSStatus zv_touch_delete(const char *scope) {
    @autoreleasepool {
        NSMutableDictionary *q = query(scope, context(NO));
        if (!q) return errSecMissingEntitlement;
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)q);
        return status == errSecItemNotFound ? errSecSuccess : status;
    }
}

OSStatus zv_touch_store(const char *scope, const uint8_t *key, void *authorization) {
    @autoreleasepool {
        LAContext *ctx = context(NO);
        OSStatus status = available(ctx);
        if (status != errSecSuccess) return status;
        NSData *state = (__bridge NSData *)authorization;
        if (![state isEqualToData:enrollmentState(ctx)]) return ZVChanged;
        CFErrorRef error = NULL;
        SecAccessControlRef acl = NULL;
        if (@available(macOS 10.13.4, *)) {
            acl = SecAccessControlCreateWithFlags(
                NULL, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecAccessControlBiometryCurrentSet, &error);
        }
        if (error) CFRelease(error);
        if (!acl) return errSecNotAvailable;
        NSMutableDictionary *q = query(scope, ctx);
        id accessControl = CFBridgingRelease(acl);
        if (!q) return errSecMissingEntitlement;
        q[(__bridge id)kSecAttrAccessControl] = accessControl;
        q[(__bridge id)kSecAttrGeneric] = state;
        // 避免额外复制，由 Rust 在调用结束后清零源缓冲。
        q[(__bridge id)kSecValueData] = [NSData dataWithBytesNoCopy:(void *)key length:32 freeWhenDone:NO];
        status = zv_touch_delete(scope);
        if (status != errSecSuccess) return status;
        return SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    }
}

OSStatus zv_touch_unlock(const char *scope, uint8_t *key) {
    @autoreleasepool {
        bool configured = false;
        OSStatus status = zv_touch_status(scope, &configured);
        if (status != errSecSuccess) return status;
        if (!configured) return errSecItemNotFound;

        // 新上下文只交给 Security 执行 ACL。此处没有独立认证或宽松策略。
        LAContext *ctx = context(YES);
        NSMutableDictionary *q = query(scope, ctx);
        if (!q) return errSecMissingEntitlement;
        q[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef result = NULL;
        status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
        [ctx invalidate];
        if (result) {
            NSData *data = CFBridgingRelease(result);
            if (status == errSecSuccess && data.length == 32) {
                [data getBytes:key length:32];
            } else if (status == errSecSuccess) {
                status = errSecDecode;
            }
        } else if (status == errSecSuccess) {
            status = errSecDecode;
        }
        if (status == errSecAuthFailed) {
            OSStatus latest = zv_touch_status(scope, &configured);
            if (latest != errSecSuccess) return latest;
            if (!configured) return errSecItemNotFound;
        }
        return status;
    }
}

static NSMutableDictionary *pinQuery(const char *scope) {
    NSMutableDictionary *q = query(scope, context(NO));
    q[(__bridge id)kSecAttrService] = @"app.zerovault.desktop.pin.v1";
    return q;
}

OSStatus zv_pin_status(const char *scope) {
    @autoreleasepool {
        NSMutableDictionary *q = pinQuery(scope);
        if (!q) return errSecMissingEntitlement;
        q[(__bridge id)kSecReturnAttributes] = @YES;
        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
        if (result) CFRelease(result);
        return status;
    }
}

OSStatus zv_pin_read(const char *scope, uint8_t *buffer, size_t *len) {
    @autoreleasepool {
        NSMutableDictionary *q = pinQuery(scope);
        if (!q) return errSecMissingEntitlement;
        q[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
        if (result) {
            NSData *data = CFBridgingRelease(result);
            if (status == errSecSuccess && data.length > 0 && data.length <= *len) {
                [data getBytes:buffer length:data.length];
                *len = data.length;
            } else if (status == errSecSuccess) {
                status = errSecDecode;
            }
        } else if (status == errSecSuccess) {
            status = errSecDecode;
        }
        return status;
    }
}

OSStatus zv_pin_write(const char *scope, const uint8_t *buffer, size_t len, bool allowCreate) {
    @autoreleasepool {
        NSMutableDictionary *q = pinQuery(scope);
        if (!q) return errSecMissingEntitlement;
        NSData *data = [NSData dataWithBytesNoCopy:(void *)buffer length:len freeWhenDone:NO];
        NSDictionary *changes = @{(__bridge id)kSecValueData: data};
        OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)q, (__bridge CFDictionaryRef)changes);
        if (status == errSecItemNotFound && allowCreate) {
            q[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
            q[(__bridge id)kSecValueData] = data;
            status = SecItemAdd((__bridge CFDictionaryRef)q, NULL);
        }
        return status;
    }
}

OSStatus zv_pin_delete(const char *scope) {
    @autoreleasepool {
        NSMutableDictionary *q = pinQuery(scope);
        if (!q) return errSecMissingEntitlement;
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)q);
        return status == errSecItemNotFound ? errSecSuccess : status;
    }
}

OSStatus zv_delete_legacy_unlock(const char *account) {
    @autoreleasepool {
        NSDictionary *q = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: @"app.zerovault.desktop",
            (__bridge id)kSecAttrAccount: @(account),
            (__bridge id)kSecUseAuthenticationContext: context(NO),
        };
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)q);
        return status == errSecItemNotFound ? errSecSuccess : status;
    }
}
