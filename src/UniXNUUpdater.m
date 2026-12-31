// SPDX-License-Identifier: BSD-2-Clause-Patent
// UniXNU Updater.app — Native macOS 27 3-card Software Update UI + Local LAN / Personal GitHub Actions OTA + Keychain PAT
#import <Cocoa/Cocoa.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonHMAC.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <Security/Authorization.h>
#import <Security/AuthorizationTags.h>
#import <Security/Security.h>
#import <mach-o/loader.h>
#import <signal.h>
#import <stdatomic.h>
#import <sys/stat.h>
#import <sys/sysctl.h>

#import "ed25519_verify.h"

static NSString *const kDefaultManifestPath = @"/Users/Shared/unixnu-ota/manifest.json";
static NSString *const kDefaultUpstreamRepo = @"TongHuaQWQ/UniXNU-uke-macOS";
static NSString *const kUpdaterSelfRepo      = @"TongHuaQWQ/UniXNU-Updater";
static NSString *const kDoctorCompanionRepo  = @"TongHuaQWQ/UniXNU-Doctor";
static NSString *const kDoctorInstallPath    = @"/Applications/UniXNU Doctor.app";
static NSString *const kOfficialEd25519PubKey = @"uxed1:OFOJ+ojENDiloQq3O85USdsTTs6trosqfiEyZw2JllE=";
static NSString *const kDefaultWorkflowFile  = @"build-kernel-linux.yml";
static NSString *const kTrustRegistryPath   = @"/Library/Application Support/UniXNUUpdater/trust-registry.json";
static NSString *const kComponentVersionsPath = @"/Library/Application Support/UniXNUUpdater/component-versions.json";
static NSString *const kKeychainService     = @"org.unixnu.ota-updater.github-pat";
static NSString *const kKeychainAccount     = @"github-pat";

static NSString *extractCodeSignCDHash40(NSString *path);
static BOOL isValidCDHash40(NSString *s);

static NSString *appBundleVersionString(void) {
    NSString *v = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    return (v.length > 0) ? v : @"0.3.5";
}

static NSString *installedAppBundleVersionString(NSString *appPath) {
    if (appPath.length == 0) return @"";
    NSString *plistPath = [appPath stringByAppendingPathComponent:@"Contents/Info.plist"];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (![info isKindOfClass:[NSDictionary class]]) return @"";
    NSString *v = info[@"CFBundleShortVersionString"];
    return ([v isKindOfClass:[NSString class]] && v.length > 0) ? v : @"";
}

static BOOL isSemVerString(NSString *s) {
    if (![s isKindOfClass:[NSString class]]) return NO;
    NSString *t = [[s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([t hasPrefix:@"v"]) t = [t substringFromIndex:1];
    if (t.length == 0) return NO;
    unichar c0 = [t characterAtIndex:0];
    return (c0 >= '0' && c0 <= '9') && [t rangeOfString:@"."].location != NSNotFound;
}

static NSDictionary<NSString *, NSString *> *loadLocalComponentVersions(void) {
    NSData *d = [NSData dataWithContentsOfFile:kComponentVersionsPath];
    if (!d) return @{};
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return @{};
    NSDictionary *comps = obj[@"components"];
    return [comps isKindOfClass:[NSDictionary class]] ? comps : @{};
}

static NSSet<NSString *> *loadLocalDevSuppressSet(void) {
    NSData *d = [NSData dataWithContentsOfFile:kComponentVersionsPath];
    if (!d) return [NSSet set];
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return [NSSet set];
    id arr = obj[@"dev_suppress"];
    if (![arr isKindOfClass:[NSArray class]]) return [NSSet set];
    NSMutableSet<NSString *> *out = [NSMutableSet set];
    for (id el in arr) {
        if ([el isKindOfClass:[NSString class]]) {
            NSString *s = [(NSString *)el stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (s.length > 0) [out addObject:s];
        }
    }
    return [out copy];
}

static NSComparisonResult compareSemVer(NSString *a, NSString *b) {
    NSString *sa = [[a ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    NSString *sb = [[b ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([sa hasPrefix:@"v"]) sa = [sa substringFromIndex:1];
    if ([sb hasPrefix:@"v"]) sb = [sb substringFromIndex:1];

    NSString *coreA = sa, *preA = @"";
    NSRange dashA = [sa rangeOfString:@"-"];
    if (dashA.location != NSNotFound) {
        coreA = [sa substringToIndex:dashA.location];
        preA = [sa substringFromIndex:dashA.location + 1];
    }
    NSString *coreB = sb, *preB = @"";
    NSRange dashB = [sb rangeOfString:@"-"];
    if (dashB.location != NSNotFound) {
        coreB = [sb substringToIndex:dashB.location];
        preB = [sb substringFromIndex:dashB.location + 1];
    }

    NSArray<NSString *> *pa = [coreA componentsSeparatedByString:@"."];
    NSArray<NSString *> *pb = [coreB componentsSeparatedByString:@"."];
    NSUInteger n = MAX(pa.count, pb.count);
    for (NSUInteger i = 0; i < n; i++) {
        NSInteger va = (i < pa.count) ? [pa[i] integerValue] : 0;
        NSInteger vb = (i < pb.count) ? [pb[i] integerValue] : 0;
        if (va < vb) return NSOrderedAscending;
        if (va > vb) return NSOrderedDescending;
    }
    if (preA.length == 0 && preB.length == 0) return NSOrderedSame;
    if (preA.length == 0) return NSOrderedDescending; // release > prerelease
    if (preB.length == 0) return NSOrderedAscending;
    return [preA compare:preB];
}

static BOOL fileStartsWithShebang(NSString *path) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) return NO;
    NSData *d = [fh readDataOfLength:2];
    [fh closeFile];
    if (d.length < 2) return NO;
    const uint8_t *b = (const uint8_t *)d.bytes;
    return (b[0] == '#' && b[1] == '!');
}

static void resolveUserlandCategoryVisual(NSDictionary *item, BOOL multi, NSImage **outImg, NSColor **outTint, NSString **outLabel) {
    NSString *symName = @"puzzlepiece.extension.fill";
    NSColor *tint = [NSColor controlAccentColor];
    NSString *label = @"用户态组件";
    BOOL useAppIcon = NO;

    if (multi) {
        symName = @"square.stack.3d.up.fill";
        tint = [NSColor controlAccentColor];
        label = @"多项组件";
    } else if ([item isKindOfClass:[NSDictionary class]]) {
        NSString *kind = [item[@"kind"] lowercaseString] ?: @"";
        NSString *path = [item[@"install_path"] lowercaseString] ?: @"";
        NSString *name = [item[@"name"] lowercaseString] ?: @"";
        NSString *cid  = [item[@"id"] lowercaseString] ?: @"";
        NSString *cat  = [item[@"category"] lowercaseString] ?: @"";

        if ([kind isEqualToString:@"app_self_update"] || [cat isEqualToString:@"app"] || [path containsString:@"unixnu updater.app"]) {
            useAppIcon = YES;
            symName = @"arrow.down.app.fill";
            tint = [NSColor systemBlueColor];
            label = @"软件更新";
        } else if ([cat isEqualToString:@"uefi"] || [kind isEqualToString:@"uefi_boot_zip"] || [name containsString:@"uefi"]) {
            symName = @"memorychip.fill";
            tint = [NSColor systemBlueColor];
            label = @"UEFI 固件";
        } else if ([cat isEqualToString:@"vulkan"] || [path containsString:@"libvulkan_"] || [path containsString:@"turnip"] ||
                   [name containsString:@"turnip"] || [name containsString:@"vulkan"]) {
            symName = @"flame.fill";
            tint = [NSColor systemRedColor];
            label = @"Vulkan / Turnip";
        } else if ([kind isEqualToString:@"bundle_stage"] || [cat isEqualToString:@"gpu"] || [name containsString:@"metal"] || [name containsString:@"gpu"]) {
            symName = @"cube.transparent.fill";
            tint = [NSColor systemPurpleColor];
            label = @"GPU 驱动";
        } else if ([cat isEqualToString:@"rotation"] || [path containsString:@"rotationsync"] || [cid containsString:@"rotation"]) {
            symName = @"rectangle.landscape.rotate";
            tint = [NSColor systemTealColor];
            label = @"显示与旋转";
        } else if ([cat isEqualToString:@"gunyah"] || [path containsString:@"uke-vmm"] || [path containsString:@"uke-linux"] ||
                   [path containsString:@"uke-docker"] || [path containsString:@"gunyah-"]) {
            symName = @"terminal.fill";
            tint = [NSColor systemOrangeColor];
            label = @"Gunyah 虚拟化";
        } else if ([cat isEqualToString:@"npu"] || [path containsString:@"/npu/"] || [path containsString:@"x1e-"] ||
                   [path containsString:@"island"] || [path containsString:@"bind-mount"]) {
            symName = @"cpu.fill";
            tint = [NSColor systemIndigoColor];
            label = @"NPU / ANE";
        } else if ([cat isEqualToString:@"sep"] || [path containsString:@"sep-"]) {
            symName = @"lock.shield.fill";
            tint = [NSColor systemGreenColor];
            label = @"安全伴生";
        } else if ([cat isEqualToString:@"service"] || [path containsString:@"markboot"] || [path containsString:@"wifi"] || [path containsString:@"dhcp"]) {
            symName = @"network";
            tint = [NSColor systemBlueColor];
            label = @"系统服务";
        }
    }

    if (outLabel) *outLabel = label;
    if (useAppIcon && NSApp.applicationIconImage) {
        if (outImg) *outImg = NSApp.applicationIconImage;
        if (outTint) *outTint = nil;
        return;
    }
    if (@available(macOS 11.0, *)) {
        NSImage *img = [NSImage imageWithSystemSymbolName:symName accessibilityDescription:label];
        if (!img) img = [NSImage imageWithSystemSymbolName:@"puzzlepiece.extension" accessibilityDescription:label];
        NSImageSymbolConfiguration *cfg = [NSImageSymbolConfiguration configurationWithPointSize:24.0 weight:NSFontWeightRegular];
        if (outImg) *outImg = [img imageWithSymbolConfiguration:cfg];
        if (outTint) *outTint = tint;
    } else {
        if (outImg) *outImg = NSApp.applicationIconImage;
        if (outTint) *outTint = nil;
    }
}

static NSString *userStageDir(void) {
    NSArray<NSString *> *caches = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString *base = caches.firstObject ?: NSTemporaryDirectory();
    return [base stringByAppendingPathComponent:@"org.unixnu.ota/staged"];
}

// ── Encrypted local storage (MinimalAppleSEP AppVault UXP3 -> AES-256-CBC+HMAC UXP2) ──

static NSString *patStoragePath(void) {
    NSArray<NSString *> *dirs = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    NSString *base = dirs.firstObject ?: NSHomeDirectory();
    return [[base stringByAppendingPathComponent:@"org.unixnu.ota"] stringByAppendingPathComponent:@"pat.enc"];
}

static NSString *ed25519PubKeyStoragePath(void) {
    NSArray<NSString *> *dirs = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    NSString *base = dirs.firstObject ?: NSHomeDirectory();
    return [[base stringByAppendingPathComponent:@"org.unixnu.ota"] stringByAppendingPathComponent:@"ed25519_pub.enc"];
}

static void secureZeroBytes(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

/* MinimalAppleSEP IOUserClient ABI subset (matches MinimalAppleSEPAbi.h v2) */
enum {
    kUkeSepKeybagAppVault    = 4,
    kUkeSepSelGetCaps        = 0,
    kUkeSepSelSealBlob       = 5,
    kUkeSepSelUnsealBlob     = 6,
    kUkeSepCapAppVault       = 1u << 6,
    kUkeSepAppVaultMaxLen    = 512u,
    kUkeSepBlobHdrV2Size     = 60u,
};

typedef struct {
    uint32_t abiVersion;
    uint32_t mode;
    uint32_t backendKind;
    uint32_t capabilities;
} UkeSepCapabilities;

typedef struct {
    int32_t  handle;
    uint32_t dataLen;
    uint8_t  data[kUkeSepAppVaultMaxLen + kUkeSepBlobHdrV2Size];
} UkeSepBlobReq;

static BOOL probeMinimalSepStatus(NSString **outBackend, NSString **outDiag, BOOL *outHasAppVault) {
    if (outBackend) *outBackend = @"unavailable";
    if (outDiag) *outDiag = @"";
    if (outHasAppVault) *outHasAppVault = NO;

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("MinimalAppleSEP"));
    if (!svc) return NO;

    CFTypeRef bRef = IORegistryEntryCreateCFProperty(svc, CFSTR("MinimalSEPBackend"), kCFAllocatorDefault, 0);
    if (bRef && CFGetTypeID(bRef) == CFStringGetTypeID()) {
        if (outBackend) *outBackend = (__bridge_transfer NSString *)bRef;
        else CFRelease(bRef);
    } else if (bRef) {
        CFRelease(bRef);
    }
    CFTypeRef dRef = IORegistryEntryCreateCFProperty(svc, CFSTR("MinimalSEPQteeDiag"), kCFAllocatorDefault, 0);
    if (dRef && CFGetTypeID(dRef) == CFStringGetTypeID()) {
        if (outDiag) *outDiag = (__bridge_transfer NSString *)dRef;
        else CFRelease(dRef);
    } else if (dRef) {
        CFRelease(dRef);
    }

    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) return YES;

    UkeSepCapabilities caps;
    memset(&caps, 0, sizeof(caps));
    size_t outSz = sizeof(caps);
    kr = IOConnectCallStructMethod(conn, kUkeSepSelGetCaps, NULL, 0, &caps, &outSz);
    IOServiceClose(conn);
    if (kr == KERN_SUCCESS && outSz >= sizeof(caps) &&
        caps.mode >= 3u && (caps.capabilities & kUkeSepCapAppVault) != 0u) {
        if (outHasAppVault) *outHasAppVault = YES;
    }
    return YES;
}

static NSData *minimalSepSealAppVault(NSData *plain) {
    if (!plain || plain.length == 0 || plain.length > kUkeSepAppVaultMaxLen) return nil;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("MinimalAppleSEP"));
    if (!svc) return nil;
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) return nil;

    UkeSepBlobReq req;
    memset(&req, 0, sizeof(req));
    req.handle = kUkeSepKeybagAppVault;
    req.dataLen = (uint32_t)plain.length;
    memcpy(req.data, plain.bytes, plain.length);

    uint8_t outBuf[kUkeSepAppVaultMaxLen + kUkeSepBlobHdrV2Size];
    size_t outSz = sizeof(outBuf);
    kr = IOConnectCallStructMethod(conn, kUkeSepSelSealBlob, &req, 8u + plain.length, outBuf, &outSz);
    secureZeroBytes(&req, sizeof(req));
    IOServiceClose(conn);
    if (kr != KERN_SUCCESS || outSz != plain.length + kUkeSepBlobHdrV2Size) return nil;
    return [NSData dataWithBytes:outBuf length:outSz];
}

static NSData *minimalSepUnsealAppVault(NSData *mse2) {
    if (!mse2 || mse2.length <= kUkeSepBlobHdrV2Size ||
        mse2.length > (kUkeSepAppVaultMaxLen + kUkeSepBlobHdrV2Size)) return nil;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("MinimalAppleSEP"));
    if (!svc) return nil;
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) return nil;

    UkeSepBlobReq req;
    memset(&req, 0, sizeof(req));
    req.handle = kUkeSepKeybagAppVault;
    req.dataLen = (uint32_t)mse2.length;
    memcpy(req.data, mse2.bytes, mse2.length);

    uint8_t outBuf[kUkeSepAppVaultMaxLen];
    size_t outSz = sizeof(outBuf);
    kr = IOConnectCallStructMethod(conn, kUkeSepSelUnsealBlob, &req, 8u + mse2.length, outBuf, &outSz);
    secureZeroBytes(&req, sizeof(req));
    IOServiceClose(conn);
    if (kr != KERN_SUCCESS || outSz == 0 || outSz > kUkeSepAppVaultMaxLen) {
        secureZeroBytes(outBuf, sizeof(outBuf));
        return nil;
    }
    NSData *res = [NSData dataWithBytes:outBuf length:outSz];
    secureZeroBytes(outBuf, sizeof(outBuf));
    return res;
}

static NSString *stableHardwareUUID(void) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"));
    if (svc) {
        CFTypeRef ref = IORegistryEntryCreateCFProperty(svc, CFSTR(kIOPlatformUUIDKey), kCFAllocatorDefault, 0);
        IOObjectRelease(svc);
        if (ref && CFGetTypeID(ref) == CFStringGetTypeID()) {
            NSString *uuid = (__bridge_transfer NSString *)ref;
            if (uuid.length > 0) return uuid;
        } else if (ref) {
            CFRelease(ref);
        }
    }
    return @"unixnu-uke-stable-id";
}

static void deriveLegacyDeviceKey(unsigned char outKey[32], unsigned char outIv[16]) {
    NSString *seed = [NSString stringWithFormat:@"%@|%@|%@", kKeychainService, stableHardwareUUID(), NSUserName()];
    NSData *d = [seed dataUsingEncoding:NSUTF8StringEncoding];
    CC_SHA256(d.bytes, (CC_LONG)d.length, outKey);
    NSData *ivSeed = [[seed stringByAppendingString:@"|iv"] dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char h2[32];
    CC_SHA256(ivSeed.bytes, (CC_LONG)ivSeed.length, h2);
    memcpy(outIv, h2, 16);
}

static void deriveDeviceKeyV2(unsigned char outEncKey[32], unsigned char outMacKey[32]) {
    NSString *seed = [NSString stringWithFormat:@"%@|%@|%@", kKeychainService, stableHardwareUUID(), NSUserName()];
    NSData *encSeed = [[seed stringByAppendingString:@"|enc-v2"] dataUsingEncoding:NSUTF8StringEncoding];
    CC_SHA256(encSeed.bytes, (CC_LONG)encSeed.length, outEncKey);
    NSData *macSeed = [[seed stringByAppendingString:@"|mac-v2"] dataUsingEncoding:NSUTF8StringEncoding];
    CC_SHA256(macSeed.bytes, (CC_LONG)macSeed.length, outMacKey);
}

static NSData *sealLocalSecretData(NSData *plain) {
    if (!plain || plain.length == 0) return nil;
    // 1. Prefer MinimalAppleSEP hardware/UID-bound AppVault (UXP3)
    NSData *sepSealed = minimalSepSealAppVault(plain);
    if (sepSealed.length > 0) {
        NSMutableData *out = [NSMutableData dataWithCapacity:4 + sepSealed.length];
        [out appendBytes:"UXP3" length:4];
        [out appendData:sepSealed];
        return out;
    }
    // 2. Fallback: device-bound AES-256-CBC + random IV + HMAC-SHA256 (UXP2)
    unsigned char encKey[32], macKey[32], iv[16];
    deriveDeviceKeyV2(encKey, macKey);
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(iv), iv) != errSecSuccess) {
        secureZeroBytes(encKey, sizeof(encKey));
        secureZeroBytes(macKey, sizeof(macKey));
        return nil;
    }
    NSMutableData *ct = [NSMutableData dataWithLength:plain.length + kCCBlockSizeAES128];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                 encKey, sizeof(encKey), iv, plain.bytes, plain.length,
                                 ct.mutableBytes, ct.length, &outLen);
    secureZeroBytes(encKey, sizeof(encKey));
    if (st != kCCSuccess) {
        secureZeroBytes(macKey, sizeof(macKey));
        return nil;
    }
    ct.length = outLen;

    unsigned char mac[32];
    CCHmacContext hctx;
    CCHmacInit(&hctx, kCCHmacAlgSHA256, macKey, sizeof(macKey));
    CCHmacUpdate(&hctx, "UXP2", 4);
    CCHmacUpdate(&hctx, iv, sizeof(iv));
    CCHmacUpdate(&hctx, ct.bytes, ct.length);
    CCHmacFinal(&hctx, mac);
    secureZeroBytes(macKey, sizeof(macKey));

    NSMutableData *blob = [NSMutableData dataWithCapacity:4 + sizeof(iv) + sizeof(mac) + ct.length];
    [blob appendBytes:"UXP2" length:4];
    [blob appendBytes:iv length:sizeof(iv)];
    [blob appendBytes:mac length:sizeof(mac)];
    [blob appendData:ct];
    return blob;
}

static NSData *unsealLocalSecretData(NSData *enc, NSString **outFormat) {
    if (outFormat) *outFormat = @"none";
    if (enc.length == 0) return nil;

    // v3 format: "UXP3" (4) || MinimalAppleSEP MSE2 blob
    if (enc.length > 4 + kUkeSepBlobHdrV2Size && memcmp(enc.bytes, "UXP3", 4) == 0) {
        if (outFormat) *outFormat = @"UXP3";
        NSData *mse2 = [enc subdataWithRange:NSMakeRange(4, enc.length - 4)];
        return minimalSepUnsealAppVault(mse2);
    }

    // v2 format: "UXP2" (4) || random IV (16) || HMAC-SHA256 (32) || ciphertext
    if (enc.length > 52 && memcmp(enc.bytes, "UXP2", 4) == 0) {
        if (outFormat) *outFormat = @"UXP2";
        const unsigned char *bytes = (const unsigned char *)enc.bytes;
        const unsigned char *iv = bytes + 4;
        const unsigned char *mac = bytes + 20;
        const unsigned char *ct = bytes + 52;
        size_t ctLen = enc.length - 52;

        unsigned char encKey[32], macKey[32], wantMac[32];
        deriveDeviceKeyV2(encKey, macKey);

        CCHmacContext hctx;
        CCHmacInit(&hctx, kCCHmacAlgSHA256, macKey, sizeof(macKey));
        CCHmacUpdate(&hctx, bytes, 20); // "UXP2" || iv
        CCHmacUpdate(&hctx, ct, ctLen);
        CCHmacFinal(&hctx, wantMac);
        secureZeroBytes(macKey, sizeof(macKey));
        if (timingsafe_bcmp(mac, wantMac, sizeof(wantMac)) != 0) {
            secureZeroBytes(encKey, sizeof(encKey));
            return nil;
        }

        NSMutableData *plain = [NSMutableData dataWithLength:ctLen + kCCBlockSizeAES128];
        size_t outLen = 0;
        CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                     encKey, sizeof(encKey), iv, ct, ctLen,
                                     plain.mutableBytes, plain.length, &outLen);
        secureZeroBytes(encKey, sizeof(encKey));
        if (st != kCCSuccess) return nil;
        plain.length = outLen;
        return plain;
    }

    // Legacy v1 format fallback (seamless upgrade for existing users)
    if (outFormat) *outFormat = @"UXP1-legacy";
    unsigned char key[32], iv[16];
    deriveLegacyDeviceKey(key, iv);
    NSMutableData *plain = [NSMutableData dataWithLength:enc.length + kCCBlockSizeAES128];
    size_t outLen = 0;
    CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                 key, sizeof(key), iv, enc.bytes, enc.length,
                                 plain.mutableBytes, plain.length, &outLen);
    secureZeroBytes(key, sizeof(key));
    secureZeroBytes(iv, sizeof(iv));
    if (st != kCCSuccess) return nil;
    plain.length = outLen;
    return plain;
}

static BOOL writeProtectedSecretFile(NSString *path, NSData *sealedBlob) {
    if (!path.length || !sealedBlob.length) return NO;
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:[path stringByDeletingLastPathComponent]
  withIntermediateDirectories:YES
                   attributes:@{NSFilePosixPermissions: @0700}
                        error:nil];
    if (![sealedBlob writeToFile:path atomically:YES]) return NO;
    [fm setAttributes:@{NSFilePosixPermissions: @0600} ofItemAtPath:path error:nil];
    return YES;
}

static NSString *loadGitHubPAT(void) {
    // 1. Try modern Data Protection Keychain silently (never touches legacy login.keychain-db)
    NSDictionary *query = @{
        (__bridge id)kSecClass:                     (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:               kKeychainService,
        (__bridge id)kSecAttrAccount:               kKeychainAccount,
        (__bridge id)kSecUseDataProtectionKeychain: @YES,
        (__bridge id)kSecReturnData:                @YES,
        (__bridge id)kSecMatchLimit:                (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result) {
        NSData *data = (__bridge_transfer NSData *)result;
        NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        return [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    // 2. Local encrypted file (UXP3 via MinimalAppleSEP AppVault, or UXP2/v1 fallback)
    NSData *enc = [NSData dataWithContentsOfFile:patStoragePath()];
    NSData *plain = unsealLocalSecretData(enc, NULL);
    if (!plain) return @"";
    NSString *s = [[NSString alloc] initWithData:plain encoding:NSUTF8StringEncoding];
    return [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
}

static BOOL saveGitHubPAT(NSString *pat) {
    NSString *trimmed = [pat stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *path = patStoragePath();
    NSFileManager *fm = [NSFileManager defaultManager];

    // Try modern Data Protection Keychain first
    NSDictionary *base = @{
        (__bridge id)kSecClass:                     (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:               kKeychainService,
        (__bridge id)kSecAttrAccount:               kKeychainAccount,
        (__bridge id)kSecUseDataProtectionKeychain: @YES,
    };
    SecItemDelete((__bridge CFDictionaryRef)base);
    if (trimmed.length == 0) {
        [fm removeItemAtPath:path error:nil];
        return YES;
    }
    NSMutableDictionary *item = [base mutableCopy];
    item[(__bridge id)kSecValueData] = [trimmed dataUsingEncoding:NSUTF8StringEncoding];
    item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlocked;
    if (SecItemAdd((__bridge CFDictionaryRef)item, NULL) == errSecSuccess) {
        [fm removeItemAtPath:path error:nil];
        return YES;
    }

    NSData *plain = [trimmed dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sealed = sealLocalSecretData(plain);
    return writeProtectedSecretFile(path, sealed);
}

// ── Ed25519 signature verification (trusted public key sealed in UXP3/UXP2) ──

static NSData *decodeFixedHexOrB64(NSString *rawStr, NSString *prefix, NSUInteger wantLen) {
    if (![rawStr isKindOfClass:[NSString class]]) return nil;
    NSString *s = [rawStr stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length == 0) return nil;
    if (prefix.length > 0 && [[s lowercaseString] hasPrefix:[prefix lowercaseString]]) {
        NSString *b64 = [[s substringFromIndex:prefix.length] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSData *d = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
        return (d.length == wantLen) ? d : nil;
    }
    if (s.length == wantLen * 2) {
        NSString *low = [s lowercaseString];
        NSMutableData *out = [NSMutableData dataWithLength:wantLen];
        uint8_t *dst = (uint8_t *)out.mutableBytes;
        for (NSUInteger i = 0; i < wantLen; i++) {
            unichar c1 = [low characterAtIndex:i * 2];
            unichar c2 = [low characterAtIndex:i * 2 + 1];
            int v1 = (c1 >= '0' && c1 <= '9') ? (c1 - '0') : ((c1 >= 'a' && c1 <= 'f') ? (c1 - 'a' + 10) : -1);
            int v2 = (c2 >= '0' && c2 <= '9') ? (c2 - '0') : ((c2 >= 'a' && c2 <= 'f') ? (c2 - 'a' + 10) : -1);
            if (v1 < 0 || v2 < 0) return nil;
            dst[i] = (uint8_t)((v1 << 4) | v2);
        }
        return out;
    }
    return nil;
}

static NSString *loadTrustedEd25519PubKeyString(NSString **outStorageFmt) {
    if (outStorageFmt) *outStorageFmt = @"none";
    NSData *enc = [NSData dataWithContentsOfFile:ed25519PubKeyStoragePath()];
    if (enc.length > 0) {
        NSData *plain = unsealLocalSecretData(enc, outStorageFmt);
        if (plain && plain.length > 0) {
            NSString *s = [[NSString alloc] initWithData:plain encoding:NSUTF8StringEncoding];
            s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
            if (decodeFixedHexOrB64(s, @"uxed1:", UNIXNU_ED25519_PUBKEY_LEN) != nil) return s;
        }
    }
    // Built-in official Ed25519 public key fallback (always enforces signature verification out of the box)
    if (kOfficialEd25519PubKey.length > 0 &&
        decodeFixedHexOrB64(kOfficialEd25519PubKey, @"uxed1:", UNIXNU_ED25519_PUBKEY_LEN) != nil) {
        if (outStorageFmt) *outStorageFmt = @"builtin-official";
        return kOfficialEd25519PubKey;
    }
    return @"";
}

static BOOL saveTrustedEd25519PubKeyString(NSString *pubStr) {
    NSString *trimmed = [pubStr stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *path = ed25519PubKeyStoragePath();
    NSFileManager *fm = [NSFileManager defaultManager];
    if (trimmed.length == 0) {
        [fm removeItemAtPath:path error:nil];
        return YES;
    }
    NSData *pub32 = decodeFixedHexOrB64(trimmed, @"uxed1:", UNIXNU_ED25519_PUBKEY_LEN);
    if (!pub32) return NO;
    NSString *canonical = [@"uxed1:" stringByAppendingString:[pub32 base64EncodedStringWithOptions:0]];
    NSData *plain = [canonical dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sealed = sealLocalSecretData(plain);
    return writeProtectedSecretFile(path, sealed);
}

static BOOL loadTrustedEd25519PubKey32(uint8_t out32[UNIXNU_ED25519_PUBKEY_LEN], NSString **outStorageFmt) {
    NSString *s = loadTrustedEd25519PubKeyString(outStorageFmt);
    if (s.length == 0) return NO;
    NSData *d = decodeFixedHexOrB64(s, @"uxed1:", UNIXNU_ED25519_PUBKEY_LEN);
    if (d.length != UNIXNU_ED25519_PUBKEY_LEN) return NO;
    memcpy(out32, d.bytes, UNIXNU_ED25519_PUBKEY_LEN);
    return YES;
}

static NSString *trustedEd25519PubKeyFingerprintShort(void) {
    uint8_t pk[UNIXNU_ED25519_PUBKEY_LEN];
    if (!loadTrustedEd25519PubKey32(pk, NULL)) return @"<unset>";
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(pk, sizeof(pk), digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:16];
    for (int i = 0; i < 8; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

static BOOL verifyEd25519FileSignature(NSString *sha256Hex, NSString *sigText, const uint8_t pub32[UNIXNU_ED25519_PUBKEY_LEN]) {
    if (!sha256Hex.length || !sigText.length || !pub32) return NO;
    NSData *sig64 = decodeFixedHexOrB64(sigText, @"uxsig1:", UNIXNU_ED25519_SIG_LEN);
    if (sig64.length != UNIXNU_ED25519_SIG_LEN) return NO;
    NSString *msgStr = [NSString stringWithFormat:@"UX-ED25519-FILE-v1\n%@\n", [sha256Hex lowercaseString]];
    NSData *msg = [msgStr dataUsingEncoding:NSASCIIStringEncoding];
    if (!msg) return NO;
    return unixnu_ed25519_verify((const uint8_t *)sig64.bytes, (const uint8_t *)msg.bytes, msg.length, pub32) == 1;
}

static BOOL verifyEd25519ManifestSignature(NSData *rawManifestData, NSString *sigText, const uint8_t pub32[UNIXNU_ED25519_PUBKEY_LEN]) {
    if (!rawManifestData.length || !sigText.length || !pub32) return NO;
    NSData *sig64 = decodeFixedHexOrB64(sigText, @"uxsig1:", UNIXNU_ED25519_SIG_LEN);
    if (sig64.length != UNIXNU_ED25519_SIG_LEN) return NO;
    static const char kDom[] = "UX-ED25519-MANIFEST-v1\n";
    NSMutableData *msg = [NSMutableData dataWithCapacity:(sizeof(kDom) - 1) + rawManifestData.length];
    [msg appendBytes:kDom length:(sizeof(kDom) - 1)];
    [msg appendData:rawManifestData];
    return unixnu_ed25519_verify((const uint8_t *)sig64.bytes, (const uint8_t *)msg.bytes, msg.length, pub32) == 1;
}

static NSString *patExpiryWarningString(BOOL *outExpired) {
    if (outExpired) *outExpired = NO;
    NSString *expStr = [[NSUserDefaults standardUserDefaults] stringForKey:@"ghPatExpiryDate"];
    if (expStr.length != 10) return nil;
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    df.dateFormat = @"yyyy-MM-dd";
    NSDate *expDate = [df dateFromString:expStr];
    if (!expDate) return nil;
    NSInteger days = (NSInteger)ceil([expDate timeIntervalSinceNow] / 86400.0);
    if (days <= 0) {
        if (outExpired) *outExpired = YES;
        return [NSString stringWithFormat:@"GitHub PAT 已于 %@ 过期，请点「配置…」重新生成", expStr];
    }
    if (days <= 7) {
        return [NSString stringWithFormat:@"GitHub PAT 将在 %ld 天后（%@）过期，请提前续期", (long)days, expStr];
    }
    return nil;
}

static NSString *sha256OfFile(NSString *path) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) return nil;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    @autoreleasepool {
        while (YES) {
            NSData *chunk = [fh readDataOfLength:262144];
            if (chunk.length == 0) break;
            CC_SHA256_Update(&ctx, chunk.bytes, (CC_LONG)chunk.length);
        }
    }
    [fh closeFile];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static void cleanupStagedImages(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dir = userStageDir();
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:dir error:nil];
    for (NSString *name in items) {
        if ([name hasSuffix:@".img"] || [name hasSuffix:@".tmp"] ||
            [name hasSuffix:@".zip"] || [name hasPrefix:@"part_"] ||
            [name isEqualToString:@"unzipped"]) {
            [fm removeItemAtPath:[dir stringByAppendingPathComponent:name] error:nil];
        }
    }
}

static NSAttributedString *renderMarkdownAttributedString(NSString *raw, CGFloat baseSize) {
    if (![raw isKindOfClass:[NSString class]] || raw.length == 0) {
        return [[NSAttributedString alloc] initWithString:@""];
    }
    NSMutableAttributedString *out = [[NSMutableAttributedString alloc] init];
    NSArray<NSString *> *lines = [raw componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    NSFont *bodyFont = [NSFont systemFontOfSize:baseSize];
    NSFont *boldFont = [NSFont systemFontOfSize:baseSize weight:NSFontWeightSemibold];
    NSFont *codeFont = [NSFont monospacedSystemFontOfSize:(baseSize - 0.5) weight:NSFontWeightRegular];
    NSFont *h2Font   = [NSFont systemFontOfSize:(baseSize + 1.5) weight:NSFontWeightBold];
    NSFont *h3Font   = [NSFont systemFontOfSize:(baseSize + 0.5) weight:NSFontWeightSemibold];

    for (NSUInteger idx = 0; idx < lines.count; idx++) {
        NSString *line = lines[idx];
        NSString *trim = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (trim.length == 0) continue;

        NSFont *lineFont = bodyFont;
        NSColor *lineColor = [NSColor labelColor];
        BOOL isHeading = NO;
        if ([trim hasPrefix:@"### "]) {
            trim = [trim substringFromIndex:4];
            lineFont = h3Font;
            isHeading = YES;
        } else if ([trim hasPrefix:@"## "]) {
            trim = [trim substringFromIndex:3];
            lineFont = h2Font;
            isHeading = YES;
        } else if ([trim hasPrefix:@"# "]) {
            trim = [trim substringFromIndex:2];
            lineFont = h2Font;
            isHeading = YES;
        } else if ([trim hasPrefix:@"- "] || [trim hasPrefix:@"* "]) {
            trim = [@"• " stringByAppendingString:[trim substringFromIndex:2]];
        }

        if (out.length > 0) {
            [out appendAttributedString:[[NSAttributedString alloc] initWithString:@"\n"]];
        }

        NSMutableParagraphStyle *ps = [[NSMutableParagraphStyle alloc] init];
        ps.lineSpacing = 3.5;
        ps.paragraphSpacing = isHeading ? 4.0 : 2.5;
        ps.paragraphSpacingBefore = (isHeading && out.length > 0) ? 7.0 : 0.0;

        // Parse inline **bold** and `code` tokens cleanly
        NSUInteger pos = 0;
        NSUInteger len = trim.length;
        while (pos < len) {
            NSRange bRange = [trim rangeOfString:@"**" options:0 range:NSMakeRange(pos, len - pos)];
            NSRange cRange = [trim rangeOfString:@"`" options:0 range:NSMakeRange(pos, len - pos)];
            NSUInteger nextTok = NSNotFound;
            BOOL isBoldTok = NO;
            if (bRange.location != NSNotFound && (cRange.location == NSNotFound || bRange.location < cRange.location)) {
                nextTok = bRange.location;
                isBoldTok = YES;
            } else if (cRange.location != NSNotFound) {
                nextTok = cRange.location;
                isBoldTok = NO;
            }

            if (nextTok == NSNotFound) {
                NSString *seg = [trim substringFromIndex:pos];
                [out appendAttributedString:[[NSAttributedString alloc] initWithString:seg attributes:@{
                    NSFontAttributeName: lineFont,
                    NSForegroundColorAttributeName: lineColor,
                    NSParagraphStyleAttributeName: ps
                }]];
                break;
            }
            if (nextTok > pos) {
                NSString *seg = [trim substringWithRange:NSMakeRange(pos, nextTok - pos)];
                [out appendAttributedString:[[NSAttributedString alloc] initWithString:seg attributes:@{
                    NSFontAttributeName: lineFont,
                    NSForegroundColorAttributeName: lineColor,
                    NSParagraphStyleAttributeName: ps
                }]];
            }
            NSString *delim = isBoldTok ? @"**" : @"`";
            NSUInteger contentStart = nextTok + delim.length;
            NSRange closeRange = (contentStart < len)
                ? [trim rangeOfString:delim options:0 range:NSMakeRange(contentStart, len - contentStart)]
                : NSMakeRange(NSNotFound, 0);
            if (closeRange.location == NSNotFound) {
                NSString *seg = [trim substringFromIndex:nextTok];
                [out appendAttributedString:[[NSAttributedString alloc] initWithString:seg attributes:@{
                    NSFontAttributeName: lineFont,
                    NSForegroundColorAttributeName: lineColor,
                    NSParagraphStyleAttributeName: ps
                }]];
                break;
            }
            NSString *inner = [trim substringWithRange:NSMakeRange(contentStart, closeRange.location - contentStart)];
            if (isBoldTok) {
                inner = [inner stringByReplacingOccurrencesOfString:@"`" withString:@""];
            }
            [out appendAttributedString:[[NSAttributedString alloc] initWithString:inner attributes:@{
                NSFontAttributeName: isBoldTok ? boldFont : codeFont,
                NSForegroundColorAttributeName: isBoldTok ? [NSColor labelColor] : [NSColor secondaryLabelColor],
                NSParagraphStyleAttributeName: ps
            }]];
            pos = closeRange.location + delim.length;
        }
    }
    return out;
}

static uint64_t detectedPhysicalMemoryBytes(void) {
    uint64_t memBytes = 0;
    size_t len = sizeof(memBytes);
    if (sysctlbyname("hw.memsize", &memBytes, &len, NULL, 0) == 0 && memBytes > 0) {
        return memBytes;
    }
    return [[NSProcessInfo processInfo] physicalMemory];
}

static NSString *detectedRamSku(void) {
    static const uint64_t kTenGiB = 10ULL * 1024ULL * 1024ULL * 1024ULL;
    return (detectedPhysicalMemoryBytes() >= kTenGiB) ? @"12g" : @"8g";
}

static NSString *detectedRamDisplayString(void) {
    return [detectedRamSku() isEqualToString:@"12g"] ? @"12 GB" : @"8 GB";
}

static NSString *osBuildSummary(void) {
    char buf[128] = {0};
    size_t len = sizeof(buf) - 1;
    if (sysctlbyname("kern.osversion", buf, &len, NULL, 0) == 0 && buf[0]) {
        return [NSString stringWithFormat:@"macOS Golden Gate 27.3 (%s) · UniXNU", buf];
    }
    return @"macOS Golden Gate 27.3 · UniXNU";
}

static BOOL kernelSupportsOtaSlotCtrl(void) {
    size_t len = 0;
    return sysctlbyname("kern.unixnu_ota_slot_ctrl", NULL, &len, NULL, 0) == 0;
}

static BOOL kernelSupportsOtaFlash(void) {
    size_t len = 0;
    return sysctlbyname("kern.unixnu_ota_status", NULL, &len, NULL, 0) == 0;
}

static BOOL kernelSupportsOtaDumpActive(void) {
    size_t len = 0;
    return sysctlbyname("kern.unixnu_ota_dump_active", NULL, &len, NULL, 0) == 0;
}

static NSString *sysctlString(const char *name) {
    char buf[1024] = {0};
    size_t len = sizeof(buf) - 1;
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0 || !buf[0]) return @"";
    return [NSString stringWithUTF8String:buf] ?: @"";
}

static NSString *otaFlashStatusRaw(void) {
    char buf[512] = {0};
    size_t len = sizeof(buf) - 1;
    if (sysctlbyname("kern.unixnu_ota_status", buf, &len, NULL, 0) != 0) return @"";
    return [NSString stringWithUTF8String:buf];
}

static NSString *otaSlotSummary(BOOL *outOk, NSString **outActiveSlot, NSString **outTargetSlot, BOOL *outTargetUnbootable) {
    if (outOk) *outOk = NO;
    if (outActiveSlot) *outActiveSlot = nil;
    if (outTargetSlot) *outTargetSlot = nil;
    if (outTargetUnbootable) *outTargetUnbootable = NO;
    char buf[512] = {0};
    size_t len = sizeof(buf) - 1;
    if (sysctlbyname("kern.unixnu_ota_slots", buf, &len, NULL, 0) != 0 || !buf[0]) {
        return @"未探测到内核 LUN4 探针（需 r82a+）";
    }
    NSString *raw = [NSString stringWithUTF8String:buf];
    NSString *ok = @"0", *act = @"?", *tgt = @"?", *hcrc = @"0", *ecrc = @"0";
    NSString *bootA = @"", *bootB = @"";
    for (NSString *tok in [raw componentsSeparatedByString:@" "]) {
        if ([tok hasPrefix:@"ok="]) ok = [tok substringFromIndex:3];
        else if ([tok hasPrefix:@"active="]) act = [tok substringFromIndex:7];
        else if ([tok hasPrefix:@"target="]) tgt = [tok substringFromIndex:7];
        else if ([tok hasPrefix:@"hcrc="]) hcrc = [tok substringFromIndex:5];
        else if ([tok hasPrefix:@"ecrc="]) ecrc = [tok substringFromIndex:5];
        else if ([tok hasPrefix:@"boot_a="]) bootA = tok;
        else if ([tok hasPrefix:@"boot_b="]) bootB = tok;
    }
    if ([ok isEqualToString:@"1"] && ([act isEqualToString:@"a"] || [act isEqualToString:@"b"])) {
        if (outOk) *outOk = YES;
        if (outActiveSlot) *outActiveSlot = act;
        if (outTargetSlot) *outTargetSlot = tgt;
        NSString *tgtInfo = [tgt isEqualToString:@"a"] ? bootA : bootB;
        if (outTargetUnbootable && ([tgtInfo containsString:@"u1)"] || [tgtInfo containsString:@"t0,s0"])) {
            *outTargetUnbootable = YES;
        }
        return [NSString stringWithFormat:@"当前槽位 %@ → 目标槽位 %@ · GPT %@",
                [act uppercaseString], [tgt uppercaseString],
                ([hcrc isEqualToString:@"1"] && [ecrc isEqualToString:@"1"]) ? @"✓" : @"!"];
    }
    return [NSString stringWithFormat:@"LUN4 GPT 异常（%@）", raw.length > 48 ? [raw substringToIndex:48] : raw];
}

static NSBox *makeMacOS27Card(NSRect frame) {
    NSBox *card = [[NSBox alloc] initWithFrame:frame];
    card.boxType = NSBoxCustom;
    card.cornerRadius = 11.0;
    card.borderWidth = 0.0;
    card.fillColor = [[NSColor labelColor] colorWithAlphaComponent:0.042];
    card.titlePosition = NSNoTitle;
    card.contentViewMargins = NSZeroSize;
    return card;
}

static NSBox *makeSoftSep(NSRect frame) {
    NSBox *s = [[NSBox alloc] initWithFrame:frame];
    s.boxType = NSBoxCustom;
    s.borderWidth = 0.0;
    s.fillColor = [[NSColor labelColor] colorWithAlphaComponent:0.07];
    s.titlePosition = NSNoTitle;
    return s;
}

static BOOL isSafeRelativeZipEntry(NSString *entry) {
    if (entry.length == 0) return NO;
    if ([entry hasPrefix:@"/"] || [entry containsString:@"\\"]) return NO;
    for (NSString *comp in [entry componentsSeparatedByString:@"/"]) {
        if ([comp isEqualToString:@".."]) return NO;
    }
    return YES;
}

static BOOL runUnzip(NSString *zipPath, NSString *destDir) {
    NSFileManager *fm = [NSFileManager defaultManager];
    struct stat zst;
    if (lstat(zipPath.fileSystemRepresentation, &zst) != 0 || !S_ISREG(zst.st_mode)) {
        return NO;
    }

    // 1. Pre-flight Zip Slip check: inspect member paths before extracting
    NSTask *listTask = [[NSTask alloc] init];
    listTask.launchPath = @"/usr/bin/unzip";
    listTask.arguments = @[@"-Z1", zipPath];
    NSPipe *listPipe = [NSPipe pipe];
    listTask.standardOutput = listPipe;
    listTask.standardError = [NSPipe pipe];
    @try {
        [listTask launch];
        NSData *listData = [[listPipe fileHandleForReading] readDataToEndOfFile];
        [listTask waitUntilExit];
        if (listTask.terminationStatus != 0 || listData.length == 0) return NO;
        NSString *listStr = [[NSString alloc] initWithData:listData encoding:NSUTF8StringEncoding];
        if (!listStr) return NO;
        NSUInteger entryCount = 0;
        for (NSString *rawLine in [listStr componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            if (rawLine.length == 0) continue;
            if (!isSafeRelativeZipEntry(rawLine)) return NO;
            entryCount++;
        }
        if (entryCount == 0) return NO;
    } @catch (NSException *e) {
        return NO;
    }

    // 2. Pre-flight symlink check via zipinfo mode column
    NSTask *infoTask = [[NSTask alloc] init];
    infoTask.launchPath = @"/usr/bin/unzip";
    infoTask.arguments = @[@"-Z", zipPath];
    NSPipe *infoPipe = [NSPipe pipe];
    infoTask.standardOutput = infoPipe;
    infoTask.standardError = [NSPipe pipe];
    @try {
        [infoTask launch];
        NSData *infoData = [[infoPipe fileHandleForReading] readDataToEndOfFile];
        [infoTask waitUntilExit];
        if (infoTask.terminationStatus != 0) return NO;
        NSString *infoStr = [[NSString alloc] initWithData:infoData encoding:NSUTF8StringEncoding] ?: @"";
        for (NSString *line in [infoStr componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            if (line.length >= 10 && [line characterAtIndex:0] == 'l') {
                return NO; // Reject symlink entries inside archive
            }
        }
    } @catch (NSException *e) {
        return NO;
    }

    [fm removeItemAtPath:destDir error:nil];
    if (![fm createDirectoryAtPath:destDir
       withIntermediateDirectories:YES
                        attributes:@{NSFilePosixPermissions: @(0700)}
                             error:nil]) {
        return NO;
    }
    NSTask *task = [[NSTask alloc] init];
    task.launchPath = @"/usr/bin/unzip";
    task.arguments = @[@"-o", @"-q", zipPath, @"-d", destDir];
    @try {
        [task launch];
        [task waitUntilExit];
        if (task.terminationStatus != 0) {
            [fm removeItemAtPath:destDir error:nil];
            return NO;
        }
    } @catch (NSException *e) {
        [fm removeItemAtPath:destDir error:nil];
        return NO;
    }

    // 3. Post-extraction verification: reject any symlinks on disk
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:destDir];
    for (NSString *rel in en) {
        NSString *full = [destDir stringByAppendingPathComponent:rel];
        struct stat st;
        if (lstat(full.fileSystemRepresentation, &st) != 0 || S_ISLNK(st.st_mode)) {
            [fm removeItemAtPath:destDir error:nil];
            return NO;
        }
    }
    return YES;
}

static NSString *findFileRecursive(NSString *dir, BOOL (^matcher)(NSString *name)) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:dir];
    for (NSString *rel in en) {
        NSString *full = [dir stringByAppendingPathComponent:rel];
        struct stat st;
        if (lstat(full.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode)) {
            if (matcher([rel lastPathComponent])) return full;
        }
    }
    return nil;
}

static NSString *findDirectoryRecursive(NSString *dir, BOOL (^matcher)(NSString *name)) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:dir];
    for (NSString *rel in en) {
        NSString *full = [dir stringByAppendingPathComponent:rel];
        struct stat st;
        if (lstat(full.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode)) {
            if (matcher([rel lastPathComponent])) return full;
        }
    }
    return nil;
}

static NSString *parseFirstSha256HexFromText(NSString *text) {
    if (![text isKindOfClass:[NSString class]] || text.length < 64) return nil;
    NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    for (NSString *tok in [text componentsSeparatedByCharactersInSet:ws]) {
        NSString *low = [tok lowercaseString];
        if (low.length != 64) continue;
        BOOL ok = YES;
        for (NSUInteger i = 0; i < 64; i++) {
            unichar c = [low characterAtIndex:i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { ok = NO; break; }
        }
        if (ok) return low;
    }
    return nil;
}

static BOOL verifyArm64MachOHeader(NSString *path, NSString **errOut) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) {
        if (errOut) *errOut = @"无法读取 Mach-O 二进制";
        return NO;
    }
    unsigned long long fileSize = [fh seekToEndOfFile];
    [fh seekToFileOffset:0];
    if (fileSize < sizeof(struct mach_header_64)) {
        [fh closeFile];
        if (errOut) *errOut = @"Mach-O 文件体积过小或已截断";
        return NO;
    }
    NSData *hdrData = [fh readDataOfLength:sizeof(struct mach_header_64)];
    if (hdrData.length < sizeof(struct mach_header_64)) {
        [fh closeFile];
        if (errOut) *errOut = @"读取 Mach-O 文件头失败";
        return NO;
    }
    struct mach_header_64 mh;
    memcpy(&mh, hdrData.bytes, sizeof(mh));
    if (mh.magic != MH_MAGIC_64 || mh.cputype != CPU_TYPE_ARM64) {
        [fh closeFile];
        if (errOut) *errOut = @"不是有效的 ARM64 64 位 Mach-O 二进制";
        return NO;
    }
    if (mh.ncmds == 0 || mh.sizeofcmds == 0 ||
        (unsigned long long)sizeof(struct mach_header_64) + (unsigned long long)mh.sizeofcmds > fileSize ||
        mh.sizeofcmds > (4U * 1024U * 1024U)) {
        [fh closeFile];
        if (errOut) *errOut = @"Mach-O 加载命令区越界或异常";
        return NO;
    }
    NSData *lcData = [fh readDataOfLength:mh.sizeofcmds];
    [fh closeFile];
    if (lcData.length < mh.sizeofcmds) {
        if (errOut) *errOut = @"Mach-O 加载命令区读取截断";
        return NO;
    }
    const uint8_t *p = (const uint8_t *)lcData.bytes;
    uint32_t off = 0;
    BOOL hasSegment = NO;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        if (off + sizeof(struct load_command) > mh.sizeofcmds) {
            if (errOut) *errOut = @"Mach-O 加载命令截断";
            return NO;
        }
        struct load_command lc;
        memcpy(&lc, p + off, sizeof(lc));
        if (lc.cmdsize < sizeof(struct load_command) || (lc.cmdsize & 3U) != 0 ||
            off + lc.cmdsize > mh.sizeofcmds) {
            if (errOut) *errOut = @"Mach-O 加载命令长度或对齐非法";
            return NO;
        }
        if (lc.cmd == LC_SEGMENT_64) hasSegment = YES;
        off += lc.cmdsize;
    }
    if (!hasSegment) {
        if (errOut) *errOut = @"Mach-O 缺少有效 LC_SEGMENT_64 段";
        return NO;
    }
    return YES;
}

static BOOL verifyVendorBootImageHeader(NSString *path, NSString **errOut) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) {
        if (errOut) *errOut = @"无法读取镜像文件";
        return NO;
    }
    unsigned long long fileSize = [fh seekToEndOfFile];
    [fh seekToFileOffset:0];
    if (fileSize < (1024ULL * 1024ULL) || fileSize > (256ULL * 1024ULL * 1024ULL)) {
        [fh closeFile];
        if (errOut) *errOut = [NSString stringWithFormat:@"镜像体积异常 (%.2f MB)", (double)fileSize / 1048576.0];
        return NO;
    }
    NSData *head = [fh readDataOfLength:512];
    [fh closeFile];
    if (head.length < 512) {
        if (errOut) *errOut = @"读取镜像头部失败";
        return NO;
    }
    const uint8_t *b = (const uint8_t *)head.bytes;
    BOOL isVndrBoot = (memcmp(b, "VNDRBOOT", 8) == 0);
    BOOL isAndroidBoot = (memcmp(b, "ANDROID!", 8) == 0);
    BOOL isFatPayload = (b[510] == 0x55 && b[511] == 0xAA);
    if (!isVndrBoot && !isAndroidBoot && !isFatPayload) {
        if (errOut) *errOut = @"镜像文件头无效（非 VNDRBOOT / ANDROID! / FAT 载荷）";
        return NO;
    }
    return YES;
}

static NSString *runQuickToolOutput(NSString *launchPath, NSArray<NSString *> *args) {
    NSTask *t = [[NSTask alloc] init];
    t.launchPath = launchPath;
    t.arguments = args;
    NSPipe *p = [NSPipe pipe];
    t.standardOutput = p;
    t.standardError = [NSPipe pipe];
    @try {
        [t launch];
        NSData *d = [[p fileHandleForReading] readDataToEndOfFile];
        [t waitUntilExit];
        NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        return [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
    } @catch (NSException *e) {
        return @"";
    }
}

@interface FlippedClipDocumentView : NSView
@end
@implementation FlippedClipDocumentView
- (BOOL)isFlipped { return YES; }
@end

@interface UniXNUUpdaterApp : NSObject <NSApplicationDelegate, NSURLSessionDownloadDelegate, NSURLSessionTaskDelegate>
@property (strong) NSWindow *window;
@property (strong) NSStatusItem *statusItem;
@property (strong) NSMenuItem *statusMenuItem;

@property (strong) NSString *manifestSource;
@property (strong) NSDictionary *manifest;
@property (strong) NSURLSession *session;
@property (strong) NSURLSessionDownloadTask *downloadTask;
@property (assign) BOOL busy;
@property (assign) BOOL mtDownloadCancelled;
@property (assign) NSTimeInterval dlStartTime;
@property (assign) int64_t mtTotalBytes;
@property (strong) NSTimer *mtProgressTimer;
@property (assign) AuthorizationRef authRef;
@property (strong) NSTimer *flashPollTimer;
@property (strong) NSTimer *cloudBuildPollTimer;
@property (strong) NSTimer *autoCheckTimer;
@property (strong) NSMenuItem *autoCheckMenuItem;
@property (strong) NSButton *diagExportButton;
@property (assign) BOOL readyToReboot;
@property (strong) NSString *rollbackBanner;
@property (strong) NSString *upstreamLatestVersion;
@property (strong) NSString *upstreamLatestNotes;
@property (strong) NSString *upstreamMainSha;
@property (strong) NSDictionary *upstreamChangelogJson;
@property (strong) NSArray *officialUserlandUpdates;
@property (strong) NSArray<NSDictionary *> *ghSuccessfulRuns;
@property (assign) BOOL forceRollbackSelection;
@property (strong) NSString *lastActiveRunId;
@property (strong) NSString *lastFailedRunUrl;
@property (strong) NSString *lastSeenLatestRunId;
@property (assign) NSTimeInterval dispatchedAtTime;
@property (strong) NSString *dispatchedPrevRunId;

@property (strong) NSProgressIndicator *spinner;
@property (strong) NSButton    *currentNotesButton;
@property (strong) NSButton    *checkButton;
@property (strong) NSTextField *updateTitle;
@property (strong) NSTextField *updateSize;
@property (strong) NSTextField *notesLabel;
@property (strong) NSButton    *updateButton;
@property (strong) NSButton    *cloudBuildButton;
@property (strong) NSProgressIndicator *progressBar;
@property (strong) NSTextField *progressLabel;
@property (strong) NSPopUpButton *channelPopup;
@property (strong) NSButton      *historyButton;
@property (strong) NSButton      *configRepoButton;
@property (strong) NSPanel       *versionInfoSheet;
@property (strong) NSBox         *topCardBox;
@property (strong) NSBox         *updCardBox;
@property (strong) NSBox         *userlandCardBox;
@property (strong) NSBox         *cfgCardBox;
@property (strong) NSImageView   *userlandIconView;
@property (strong) NSTextField   *userlandTitle;
@property (strong) NSTextField   *userlandSubtitle;
@property (strong) NSButton      *userlandInfoButton;
@property (strong) NSButton      *userlandInstallButton;
@property (strong) NSArray<NSDictionary *> *pendingUserlandUpdates;
@property (strong) NSArray<NSButton *> *userlandSheetCheckboxes;
@property (strong) NSTextField   *userlandSheetSummaryLabel;
@property (strong) NSButton      *userlandSheetInstallButton;
@property (strong) NSDictionary  *updaterSelfUpdateItem;
@property (strong) NSString      *selfUpdateProbeStatus;
@property (strong) NSDictionary  *doctorUpdateItem;
@property (strong) NSString      *doctorProbeStatus;
@property (strong) NSDictionary  *upstreamCatalogJson;
@property (strong) NSDictionary  *officialChangelogJson;
@property (assign) BOOL           continueKernelUpdateAfterUserland;
@property (strong) NSString      *pendingCoupledGpuBundlePath;
@property (strong) NSSet<NSString *> *unloadedDaemonLabels;
@property (strong) NSString      *upstreamLatestTag;
@property (strong) NSMutableArray<NSDictionary *> *standaloneUserlandItems;
@property (assign) BOOL           localChannelUnlocked;
@property (assign) BOOL           userlandBusy;
@property (strong) NSTextField   *configExpiryField;
@property (strong) NSTextField   *slotStatusLabel;
@property (strong) NSSwitch      *dryRunSwitch;

@property (assign) NSInteger      lastChannelIndex;
@property (strong) NSTask        *localBuildTask;
@property (strong) NSPipe        *localBuildPipe;
@property (strong) NSMutableString *localBuildLineBuf;
@property (strong) NSString      *localBuildLogPath;
@property (strong) NSDictionary  *localBuildProbeJson;
@property (strong) NSString      *localBuildArtifactPath;
@property (strong) NSString      *localBuildArtifactSha256;
@property (strong) NSString      *localBuildArtifactVer;
@property (assign) BOOL           localBuildRunning;
@property (assign) BOOL           localBuildCancelled;
@property (assign) IOPMAssertionID localBuildSleepAssertion;
@property (strong) NSPanel       *localBuildSetupSheet;
@end

@implementation UniXNUUpdaterApp {
    _Atomic int64_t _mtBytesDone;
}

- (void)updateMenuBarSymbol:(NSString *)symbolName text:(NSString *)text detail:(NSString *)detail {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (@available(macOS 11.0, *)) {
            NSString *sym = symbolName.length ? symbolName : @"gear.badge";
            NSImage *img = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:@"UniXNU 更新"];
            if (img) {
                [img setTemplate:YES];
                self.statusItem.button.image = img;
            }
        }
        self.statusItem.button.title = text ?: @"";
        if (self.statusMenuItem && detail.length > 0) {
            self.statusMenuItem.title = detail;
            self.statusMenuItem.hidden = NO;
        } else if (self.statusMenuItem) {
            self.statusMenuItem.title = @"状态：空闲";
        }
    });
}

- (void)updateMenuBarBadge:(NSString *)badge detail:(NSString *)detail {
    [self updateMenuBarSymbol:@"gear.badge" text:(badge ?: @"") detail:detail];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    [self parseArgs];
    [self setupMainMenu];
    [self setupStatusItem];
    [self buildWindow];
    [self showWindow:nil];
    [self checkForUpdate:nil];
}

- (void)setupMainMenu {
    NSMenu *mainMenu = [[NSMenu alloc] init];

    NSMenuItem *appItem = [[NSMenuItem alloc] init];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"UniXNU 更新"];
    NSMenuItem *diagItem = [appMenu addItemWithTitle:@"导出诊断报告…" action:@selector(exportDiagnostics:) keyEquivalent:@"d"];
    diagItem.target = self;
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"关闭窗口" action:@selector(performClose:) keyEquivalent:@"w"];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"退出 UniXNU 更新" action:@selector(terminate:) keyEquivalent:@"q"];
    appItem.submenu = appMenu;
    [mainMenu addItem:appItem];

    // Standard Edit menu enables Cmd+V / Cmd+C / Cmd+X / Cmd+A / Cmd+Z in all NSTextField & NSSecureTextField controls
    NSMenuItem *editItem = [[NSMenuItem alloc] init];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"编辑"];
    [editMenu addItemWithTitle:@"撤销" action:@selector(undo:) keyEquivalent:@"z"];
    [editMenu addItemWithTitle:@"重做" action:@selector(redo:) keyEquivalent:@"Z"];
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItemWithTitle:@"剪切" action:@selector(cut:) keyEquivalent:@"x"];
    [editMenu addItemWithTitle:@"拷贝" action:@selector(copy:) keyEquivalent:@"c"];
    [editMenu addItemWithTitle:@"粘贴" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"全选" action:@selector(selectAll:) keyEquivalent:@"a"];
    editItem.submenu = editMenu;
    [mainMenu addItem:editItem];

    [NSApp setMainMenu:mainMenu];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    return NO;
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    if (!flag) {
        [self showWindow:nil];
    }
    return YES;
}

- (void)parseArgs {
    self.manifestSource = kDefaultManifestPath;
    self.localChannelUnlocked = NO;
    NSArray<NSString *> *args = [[NSProcessInfo processInfo] arguments];
    for (NSUInteger i = 1; i < args.count; i++) {
        if ([args[i] isEqualToString:@"--allow-local-dev"]) {
            self.localChannelUnlocked = YES;
        } else if ([args[i] isEqualToString:@"--manifest"] && i + 1 < args.count) {
            self.manifestSource = args[i + 1];
            i++;
        }
    }
}

static BOOL isSafeGitHubSlug(NSString *s) {
    if (s.length == 0 || s.length > 100) return NO;
    if ([s isEqualToString:@"."] || [s isEqualToString:@".."]) return NO;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        BOOL ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return NO;
    }
    return YES;
}

static NSString *normalizeGitHubRepo(NSString *raw) {
    NSString *s = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length == 0) return @"";
    for (NSString *prefix in @[@"https://github.com/", @"http://github.com/", @"github.com/", @"git@github.com:"]) {
        if ([[s lowercaseString] hasPrefix:prefix]) {
            s = [s substringFromIndex:prefix.length];
            break;
        }
    }
    while ([s hasPrefix:@"/"]) s = [s substringFromIndex:1];
    while ([s hasSuffix:@"/"]) s = [s substringToIndex:s.length - 1];
    if ([s hasSuffix:@".git"]) s = [s substringToIndex:s.length - 4];
    NSArray<NSString *> *parts = [s componentsSeparatedByString:@"/"];
    if (parts.count >= 2 && isSafeGitHubSlug(parts[0]) && isSafeGitHubSlug(parts[1])) {
        return [NSString stringWithFormat:@"%@/%@", parts[0], parts[1]];
    }
    return @"";
}

- (NSString *)ghUserRepo {
    return normalizeGitHubRepo([[NSUserDefaults standardUserDefaults] stringForKey:@"ghUserRepo"] ?: @"");
}

- (NSString *)ghUpstreamRepo {
    NSString *t = normalizeGitHubRepo([[NSUserDefaults standardUserDefaults] stringForKey:@"ghUpstreamRepo"] ?: @"");
    return t.length > 0 ? t : kDefaultUpstreamRepo;
}

- (NSString *)ghWorkflowFile {
    NSString *v = [[NSUserDefaults standardUserDefaults] stringForKey:@"ghWorkflowFile"];
    NSString *t = [v stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *low = [t lowercaseString];
    if (isSafeGitHubSlug(t) && ([low hasSuffix:@".yml"] || [low hasSuffix:@".yaml"])) {
        return t;
    }
    return kDefaultWorkflowFile;
}

- (NSString *)ramSkuPreference {
    NSString *v = [[NSUserDefaults standardUserDefaults] stringForKey:@"ramSkuPreference"];
    if ([v isEqualToString:@"8g"] || [v isEqualToString:@"12g"] || [v isEqualToString:@"auto"]) {
        return v;
    }
    return @"auto";
}

- (NSString *)effectiveRamSkuForDispatch {
    NSString *pref = [self ramSkuPreference];
    if ([pref isEqualToString:@"8g"] || [pref isEqualToString:@"12g"]) {
        return pref;
    }
    return detectedRamSku();
}

- (BOOL)isGitHubChannelSelected {
    NSInteger idx = self.channelPopup.indexOfSelectedItem;
    return (idx == 1 || idx == 2);
}

- (BOOL)isFastTrackSelected {
    return self.channelPopup.indexOfSelectedItem == 2;
}

- (BOOL)isLocalBuildChannelSelected {
    return self.channelPopup.indexOfSelectedItem == 3;
}

- (BOOL)isAutoCheckEnabled {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud objectForKey:@"otaAutoCheckEnabled"] == nil) return YES; // default ON
    return [ud boolForKey:@"otaAutoCheckEnabled"];
}

- (void)scheduleAutoCheckTimer {
    [self.autoCheckTimer invalidate];
    self.autoCheckTimer = nil;
    if (![self isAutoCheckEnabled]) return;
    __weak typeof(self) weakSelf = self;
    self.autoCheckTimer = [NSTimer scheduledTimerWithTimeInterval:(6.0 * 3600.0) repeats:YES block:^(NSTimer * _Nonnull t) {
        (void)t;
        __strong typeof(self) s = weakSelf;
        if (!s || s.busy || s.userlandBusy || s.readyToReboot) return;
        [s checkForUpdate:nil];
    }];
}

- (IBAction)toggleAutoCheck:(id)sender {
    BOOL next = ![self isAutoCheckEnabled];
    [[NSUserDefaults standardUserDefaults] setBool:next forKey:@"otaAutoCheckEnabled"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    self.autoCheckMenuItem.state = next ? NSControlStateValueOn : NSControlStateValueOff;
    [self scheduleAutoCheckTimer];
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    self.progressLabel.stringValue = next ? @"已开启自动检查更新（每 6 小时后台静默检测）" : @"已关闭后台自动检查更新";
}

- (void)setupStatusItem {
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    if (@available(macOS 11.0, *)) {
        NSImage *img = [NSImage imageWithSystemSymbolName:@"gear.badge" accessibilityDescription:@"UniXNU 更新"];
        [img setTemplate:YES];
        self.statusItem.button.image = img;
    } else {
        self.statusItem.button.title = @"UniXNU";
    }
    NSMenu *menu = [[NSMenu alloc] init];
    self.statusMenuItem = [[NSMenuItem alloc] initWithTitle:@"状态：正在检查…" action:nil keyEquivalent:@""];
    self.statusMenuItem.enabled = NO;
    [menu addItem:self.statusMenuItem];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItemWithTitle:@"打开 UniXNU 更新…" action:@selector(showWindow:) keyEquivalent:@""];
    [menu addItemWithTitle:@"立即检查更新" action:@selector(checkForUpdate:) keyEquivalent:@"r"];
    self.autoCheckMenuItem = [menu addItemWithTitle:@"自动检查更新（每 6 小时）" action:@selector(toggleAutoCheck:) keyEquivalent:@""];
    self.autoCheckMenuItem.state = [self isAutoCheckEnabled] ? NSControlStateValueOn : NSControlStateValueOff;
    [menu addItemWithTitle:@"配置个人 GitHub 仓库…" action:@selector(openGitHubConfig:) keyEquivalent:@","];
    [menu addItemWithTitle:@"导出用户态与系统诊断报告…" action:@selector(exportDiagnostics:) keyEquivalent:@"d"];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItemWithTitle:@"退出 UniXNU 更新器" action:@selector(terminate:) keyEquivalent:@"q"];
    for (NSMenuItem *item in menu.itemArray) {
        if (item.action != NULL && item.action != @selector(terminate:)) item.target = self;
    }
    self.statusItem.menu = menu;
    [self scheduleAutoCheckTimer];
}

- (IBAction)showWindow:(id)sender {
    [NSApp activateIgnoringOtherApps:YES];
    if (self.window.isMiniaturized) {
        [self.window deminiaturize:nil];
    }
    [self.window makeKeyAndOrderFront:nil];
}

- (IBAction)exportDiagnostics:(id)sender {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        df.dateFormat = @"yyyyMMdd-HHmmss";
        NSString *ts = [df stringFromDate:[NSDate date]];

        NSMutableString *rep = [NSMutableString string];
        [rep appendFormat:@"# UniXNU Updater 脱敏诊断报告 (%@)\n", ts];
        [rep appendFormat:@"app_version: %@\n", appBundleVersionString()];
        [rep appendFormat:@"self_update_probe: %@\n", self.selfUpdateProbeStatus.length ? self.selfUpdateProbeStatus : @"<not-run>"];
        [rep appendFormat:@"doctor_probe: %@\n", self.doctorProbeStatus.length ? self.doctorProbeStatus : @"<not-run>"];
        NSString *chName = [self isLocalBuildChannelSelected] ? @"local-xcode-build"
                         : ([self isGitHubChannelSelected] ? ([self isFastTrackSelected] ? @"github-fast" : @"github-stable") : @"local-lan");
        [rep appendFormat:@"channel: %@\n", chName];
        [rep appendFormat:@"auto_check_enabled: %@\n", [self isAutoCheckEnabled] ? @"yes (6h)" : @"no"];
        [rep appendFormat:@"upstream_catalog_loaded: %@\n", self.upstreamCatalogJson ? @"yes (ed25519-verified)" : @"no"];
        [rep appendFormat:@"upstream_repo_configured: %@\n", [self ghUpstreamRepo]];
        [rep appendFormat:@"upstream_repo_default: %@\n", kDefaultUpstreamRepo];
        [rep appendFormat:@"upstream_changelog_loaded: %@\n", self.upstreamChangelogJson ? @"yes" : @"no"];
        [rep appendFormat:@"official_userland_updates_loaded: %@\n", self.officialUserlandUpdates ? @"yes" : @"no"];
        [rep appendFormat:@"user_repo: %@\n", [self ghUserRepo].length ? [self ghUserRepo] : @"<unset>"];
        [rep appendFormat:@"pat_configured: %@\n", loadGitHubPAT().length > 0 ? @"yes (redacted)" : @"no"];
        NSString *sepBackend = nil, *sepDiag = nil;
        BOOL sepAppVault = NO;
        BOOL sepPresent = probeMinimalSepStatus(&sepBackend, &sepDiag, &sepAppVault);
        [rep appendFormat:@"minimal_sep_present: %@\n", sepPresent ? @"yes" : @"no"];
        [rep appendFormat:@"minimal_sep_backend: %@\n", sepBackend ?: @"unavailable"];
        [rep appendFormat:@"minimal_sep_app_vault: %@\n", sepAppVault ? @"yes (UXP3)" : @"no (UXP2 fallback)"];
        if (sepDiag.length > 0) [rep appendFormat:@"minimal_sep_qtee_diag: %@\n", sepDiag];
        NSString *edFmt = nil;
        uint8_t edPk[UNIXNU_ED25519_PUBKEY_LEN];
        BOOL edEnabled = loadTrustedEd25519PubKey32(edPk, &edFmt);
        [rep appendFormat:@"ed25519_verify_policy: %@\n",
         edEnabled ? [NSString stringWithFormat:@"enforced (fp=%@, storage=%@)", trustedEd25519PubKeyFingerprintShort(), edFmt ?: @"unknown"]
                   : @"unconfigured (SHA-256 + codesign only)"];
        [rep appendFormat:@"ram_detected: %@ (%@)\n", detectedRamDisplayString(), detectedRamSku()];
        [rep appendFormat:@"ram_sku_pref: %@\n", [[NSUserDefaults standardUserDefaults] stringForKey:@"ramSkuPreference"] ?: @"auto"];
        [rep appendFormat:@"sw_vers: %@\n", [runQuickToolOutput(@"/usr/bin/sw_vers", @[]) stringByReplacingOccurrencesOfString:@"\n" withString:@" | "]];
        [rep appendFormat:@"uname: %@\n", runQuickToolOutput(@"/usr/bin/uname", @[@"-a"])];
        NSString *slotSummary = otaSlotSummary(NULL, NULL, NULL, NULL);
        [rep appendFormat:@"ota_slots: %@\n", slotSummary.length ? slotSummary : @"<unavailable>"];
        [rep appendFormat:@"ota_flash_status: %@\n", otaFlashStatusRaw().length ? otaFlashStatusRaw() : @"<unavailable>"];
        [rep appendFormat:@"kernel_ota_flash_supported: %@\n", kernelSupportsOtaFlash() ? @"yes" : @"no"];
        [rep appendFormat:@"kernel_ota_slot_ctrl_supported: %@\n", kernelSupportsOtaSlotCtrl() ? @"yes" : @"no"];
        [rep appendFormat:@"kernel_ota_dump_active_supported: %@\n\n", kernelSupportsOtaDumpActive() ? @"yes" : @"no"];

        [rep appendString:@"## Active GPU Bundle\n"];
        NSString *sysMetal = activeSystemMetalV2ExecPath(nil);
        if (sysMetal) {
            [rep appendFormat:@"path: %@\n", sysMetal];
            [rep appendFormat:@"sha256: %@\n\n", sha256OfFile(sysMetal) ?: @"<error>"];
        } else {
            [rep appendString:@"path: <not found>\n\n"];
        }

        [rep appendString:@"## Whitelisted Userland Components & Health Snapshot\n"];
        NSFileManager *dfm = [NSFileManager defaultManager];
        for (NSString *p in @[
            @"/usr/local/bin/uke-rotationsync",
            @"/Library/LaunchDaemons/com.uke.rotationsync.plist",
            @"/usr/local/bin/uke-sep-tool",
            @"/Library/LaunchDaemons/com.uke.sep-sync.plist",
            @"/usr/local/bin/uke-vmm",
            @"/usr/local/bin/uke-linux",
            @"/private/var/ngpu/npu/bin/uke-island-setup",
            @"/private/var/ngpu/npu/bin/uke-bind-mount",
            @"/Library/LaunchDaemons/org.unixnu.dynamic-island.plist",
            @"/Library/Application Support/UniXNU/AppleAuthStore/libunixnu_apple_auth_store.dylib",
            @"/usr/local/bin/unixnu-anisetted",
            @"/usr/local/bin/unixnu-sapd",
            @"/usr/local/bin/unixnu-nacd",
            @"/Library/LaunchDaemons/org.unixnu.anisetted.plist",
            @"/Library/LaunchDaemons/org.unixnu.sapd.plist",
            @"/Library/LaunchDaemons/org.unixnu.nacd.plist",
            @"/private/var/db/unixnu-auth/apns_identity.p12",
            @"/private/var/db/unixnu-auth/nac_signer.conf",
            @"/private/var/db/unixnu-auth/fp-engines/libCoreFP.so",
            @"/private/var/db/unixnu-auth/fp-engines/libstoreapi.so",
            @"/Library/GPUBundles/TurnipDarwinWSI.bundle/Contents/MacOS/TurnipDarwinWSI"
        ]) {
            BOOL ex = [dfm fileExistsAtPath:p];
            if (!ex) {
                [rep appendFormat:@"- %@: <absent>\n", p];
            } else {
                NSDictionary *attr = [dfm attributesOfItemAtPath:p error:nil];
                unsigned long perm = attr ? ([attr filePosixPermissions] & 07777UL) : 0UL;
                unsigned long uid = attr ? [attr[NSFileOwnerAccountID] unsignedLongValue] : 0UL;
                unsigned long gid = attr ? [attr[NSFileGroupOwnerAccountID] unsignedLongValue] : 0UL;
                unsigned long long fsz = attr ? [attr fileSize] : 0ULL;
                NSString *sha = sha256OfFile(p) ?: @"<unreadable>";
                NSString *cdh = @"";
                if (![p hasSuffix:@".plist"] && ![p hasSuffix:@".p12"] && ![p hasSuffix:@".conf"] && ![p hasSuffix:@".so"]) {
                    NSString *c = extractCodeSignCDHash40(p);
                    if (c.length == 40) cdh = [NSString stringWithFormat:@" cdhash=%@", c];
                }
                [rep appendFormat:@"- %@: mode=%04lo owner=%lu:%lu size=%llu sha256=%@%@\n", p, perm, uid, gid, fsz, sha, cdh];
            }
        }

        [rep appendString:@"\n## LaunchDaemons Runtime Status\n"];
        for (NSString *lbl in @[
            @"com.uke.rotationsync",
            @"com.uke.sep-sync",
            @"org.unixnu.dynamic-island",
            @"org.unixnu.anisetted",
            @"org.unixnu.sapd",
            @"org.unixnu.nacd"
        ]) {
            NSString *target = [NSString stringWithFormat:@"system/%@", lbl];
            NSString *out = runQuickToolOutput(@"/bin/launchctl", @[@"print", target]);
            if (out.length == 0) {
                [rep appendFormat:@"- %@: <not loaded in launchd>\n", lbl];
            } else {
                NSMutableArray<NSString *> *picked = [NSMutableArray array];
                for (NSString *ln in [out componentsSeparatedByString:@"\n"]) {
                    NSString *tr = [ln stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                    if ([tr hasPrefix:@"state ="] || [tr hasPrefix:@"pid ="] ||
                        [tr hasPrefix:@"last exit code ="] || [tr hasPrefix:@"program ="] ||
                        [tr hasPrefix:@"runs ="]) {
                        [picked addObject:tr];
                    }
                }
                [rep appendFormat:@"- %@: %@\n", lbl, picked.count ? [picked componentsJoinedByString:@" | "] : @"<loaded>"];
            }
        }

        [rep appendString:@"\n## Feature Probes & Recent Logs\n"];
        if ([dfm isExecutableFileAtPath:@"/usr/local/bin/uke-rotationsync"]) {
            NSString *rotSt = runQuickToolOutput(@"/usr/local/bin/uke-rotationsync", @[@"--status"]);
            [rep appendFormat:@"uke-rotationsync --status:\n%@\n", rotSt.length ? rotSt : @"<empty/failed>"];
        } else {
            [rep appendString:@"uke-rotationsync --status: <not executable/absent>\n"];
        }
        if ([dfm isExecutableFileAtPath:@"/usr/local/bin/uke-sep-tool"]) {
            NSString *sepSt = runQuickToolOutput(@"/usr/local/bin/uke-sep-tool", @[@"status"]);
            [rep appendFormat:@"uke-sep-tool status:\n%@\n", sepSt.length ? sepSt : @"<empty/failed>"];
        } else {
            [rep appendString:@"uke-sep-tool status: <not executable/absent>\n"];
        }
        NSString *mbaStat = runQuickToolOutput(@"/usr/bin/stat", @[@"-f", @"%N fstype=%T mode=%Lp", @"/System/Library/CoreServices/MenuBarAgent.app"]);
        [rep appendFormat:@"MenuBarAgent.app stat: %@\n", mbaStat.length ? mbaStat : @"<unavailable>"];
        [rep appendFormat:@"dynamic_island_disabled_flag: %@\n", [dfm fileExistsAtPath:@"/private/var/db/uke-dynamic-island-disabled"] ? @"yes" : @"no"];
        NSString *diLog = [NSString stringWithContentsOfFile:@"/var/log/uke-dynamic-island.log" encoding:NSUTF8StringEncoding error:nil];
        if (diLog.length > 0) {
            NSArray<NSString *> *lines = [diLog componentsSeparatedByString:@"\n"];
            NSUInteger start = (lines.count > 40) ? (lines.count - 40) : 0;
            NSString *tail = [[lines subarrayWithRange:NSMakeRange(start, lines.count - start)] componentsJoinedByString:@"\n"];
            [rep appendFormat:@"uke-dynamic-island.log (tail):\n%@\n", tail];
        } else {
            [rep appendString:@"uke-dynamic-island.log: <absent/empty>\n"];
        }
        NSString *nacLog = [NSString stringWithContentsOfFile:@"/private/var/tmp/unixnu-nacd.log" encoding:NSUTF8StringEncoding error:nil];
        if (nacLog.length > 0) {
            NSArray<NSString *> *lines = [nacLog componentsSeparatedByString:@"\n"];
            NSUInteger start = (lines.count > 25) ? (lines.count - 25) : 0;
            NSString *tail = [[lines subarrayWithRange:NSMakeRange(start, lines.count - start)] componentsJoinedByString:@"\n"];
            [rep appendFormat:@"unixnu-nacd.log (tail):\n%@\n", tail];
        }
        [rep appendFormat:@"pending_userland_count: %lu\n", (unsigned long)self.pendingUserlandUpdates.count];
        for (NSDictionary *pu in self.pendingUserlandUpdates) {
            [rep appendFormat:@"  - id=%@ ver=%@ kind=%@ mandatory=%@\n",
             pu[@"id"] ?: @"?", pu[@"version"] ?: @"?", pu[@"kind"] ?: @"?",
             [pu[@"mandatory_with_kernel"] boolValue] ? @"yes" : @"no"];
        }

        [rep appendString:@"\n## AppleAuthStore / Installer / Disk Health\n"];
        NSString *nmTxt = [[NSString stringWithContentsOfFile:@"/private/var/db/unixnu-auth/auth_native_mode.txt" encoding:NSUTF8StringEncoding error:nil]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"<absent (default:fast)>";
        NSString *cgTxt = [[NSString stringWithContentsOfFile:@"/private/var/db/unixnu-auth/cdpd_guard.txt" encoding:NSUTF8StringEncoding error:nil]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"<absent (default:1)>";
        [rep appendFormat:@"auth_native_mode.txt: %@\n", nmTxt];
        [rep appendFormat:@"cdpd_guard.txt: %@\n", cgTxt];
        NSDictionary *laAttr = [dfm attributesOfItemAtPath:@"/System/Volumes/Data/Library/Apple" error:nil];
        [rep appendFormat:@"/System/Volumes/Data/Library/Apple: %@\n", [laAttr fileType] ?: @"<absent>"];
        NSString *dfOut = runQuickToolOutput(@"/bin/df", @[@"-h", @"/", @"/System/Volumes/Data"]);
        [rep appendFormat:@"df_h:\n%@\n", dfOut.length ? dfOut : @"<unavailable>"];
        NSString *otOut = runQuickToolOutput(@"/usr/sbin/otctl", @[@"status"]);
        NSString *otState = @"<unavailable>";
        for (NSString *ln in [otOut componentsSeparatedByString:@"\n"]) {
            if ([ln hasPrefix:@"State:"]) { otState = ln; break; }
        }
        [rep appendFormat:@"octagon_status: %@\n", otState];
        NSString *regJson = [NSString stringWithContentsOfFile:kTrustRegistryPath encoding:NSUTF8StringEncoding error:nil];
        [rep appendFormat:@"\n## TrustCache Registry (%@)\n%@\n", kTrustRegistryPath, regJson.length ? regJson : @"<absent>"];
        NSString *verJson = [NSString stringWithContentsOfFile:kComponentVersionsPath encoding:NSUTF8StringEncoding error:nil];
        [rep appendFormat:@"\n## Component Versions Ledger (%@)\n%@\n", kComponentVersionsPath, verJson.length ? verJson : @"<absent>"];

        [rep appendString:@"\n## Staged Artifacts (user-private 0700)\n"];
        NSString *stageRoot = userStageDir();
        NSArray<NSString *> *staged = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:stageRoot error:nil];
        if (staged.count == 0) {
            [rep appendString:@"(empty)\n"];
        } else {
            for (NSString *entry in staged) {
                NSString *full = [stageRoot stringByAppendingPathComponent:entry];
                BOOL isDir = NO;
                [[NSFileManager defaultManager] fileExistsAtPath:full isDirectory:&isDir];
                if (isDir) {
                    NSString *exec = [full stringByAppendingPathComponent:@"Contents/MacOS/NativeAdrenoMetalV2"];
                    if ([[NSFileManager defaultManager] fileExistsAtPath:exec]) {
                        [rep appendFormat:@"- %@/ (exec sha256=%@)\n", entry, sha256OfFile(exec) ?: @"<err>"];
                    } else {
                        [rep appendFormat:@"- %@/\n", entry];
                    }
                } else {
                    [rep appendFormat:@"- %@ (sha256=%@)\n", entry, sha256OfFile(full) ?: @"<err>"];
                }
            }
        }

        NSString *desktop = [NSHomeDirectory() stringByAppendingPathComponent:@"Desktop"];
        NSString *outPath = [desktop stringByAppendingPathComponent:[NSString stringWithFormat:@"unixnu-updater-diag-%@.txt", ts]];
        NSError *werr = nil;
        BOOL ok = [rep writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:&werr];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (ok) {
                [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:outPath]]];
                [self postNotification:@"UniXNU 诊断报告已导出"
                                  body:[NSString stringWithFormat:@"已保存脱敏诊断报告到桌面：%@", [outPath lastPathComponent]]];
            } else {
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = [NSString stringWithFormat:@"导出诊断报告失败：%@", werr.localizedDescription ?: @"写入错误"];
            }
        });
    });
}

- (void)buildWindow {
    const CGFloat W = 496.0;
    const CGFloat H = 538.0;
    const CGFloat pad = 18.0;
    const CGFloat cw = W - pad * 2.0; // 460pt

    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, W, H)
                                              styleMask:(NSWindowStyleMaskTitled |
                                                         NSWindowStyleMaskClosable |
                                                         NSWindowStyleMaskMiniaturizable |
                                                         NSWindowStyleMaskFullSizeContentView)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = [NSString stringWithFormat:@"UniXNU 更新 v%@", appBundleVersionString()];
    self.window.titlebarAppearsTransparent = YES;
    self.window.releasedWhenClosed = NO;
    [self.window center];

    NSVisualEffectView *bg = [[NSVisualEffectView alloc] initWithFrame:NSMakeRect(0, 0, W, H)];
    bg.material = NSVisualEffectMaterialWindowBackground;
    bg.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    bg.state = NSVisualEffectStateFollowsWindowActiveState;
    self.window.contentView = bg;

    const CGFloat topY = H - 36.0;

    // ── 1. 顶部卡片：已安装 + 自动检查更新 ───────────────────────────────────
    NSBox *topCard = makeMacOS27Card(NSMakeRect(pad, topY - 88, cw, 88));
    self.topCardBox = topCard;
    [bg addSubview:topCard];
    NSView *tc = topCard.contentView;

    NSTextField *instL = [NSTextField labelWithString:@"已安装"];
    instL.frame = NSMakeRect(14, 56, 70, 18);
    instL.font = [NSFont systemFontOfSize:13.0];
    [tc addSubview:instL];

    NSTextField *instR = [NSTextField labelWithString:[NSString stringWithFormat:@"%@ · %@", osBuildSummary(), detectedRamDisplayString()]];
    instR.frame = NSMakeRect(86, 56, cw - 124, 18);
    instR.alignment = NSTextAlignmentRight;
    instR.font = [NSFont systemFontOfSize:12.0];
    instR.textColor = [NSColor secondaryLabelColor];
    [tc addSubview:instR];

    self.currentNotesButton = [[NSButton alloc] initWithFrame:NSMakeRect(cw - 34, 54, 22, 22)];
    self.currentNotesButton.bordered = NO;
    self.currentNotesButton.bezelStyle = NSBezelStyleInline;
    self.currentNotesButton.target = self;
    self.currentNotesButton.action = @selector(showCurrentVersionNotes:);
    self.currentNotesButton.toolTip = @"查看当前版本详情与更新内容";
    if (@available(macOS 11.0, *)) {
        NSImage *iImg = [NSImage imageWithSystemSymbolName:@"info.circle" accessibilityDescription:@"当前版本说明"];
        NSImageSymbolConfiguration *icfg = [NSImageSymbolConfiguration configurationWithPointSize:14.5 weight:NSFontWeightRegular];
        self.currentNotesButton.image = [iImg imageWithSymbolConfiguration:icfg];
        self.currentNotesButton.contentTintColor = [NSColor secondaryLabelColor];
    } else {
        self.currentNotesButton.title = @"i";
    }
    [tc addSubview:self.currentNotesButton];

    [tc addSubview:makeSoftSep(NSMakeRect(14, 44, cw - 28, 0.5))];

    NSTextField *autoL = [NSTextField labelWithString:@"自动检查更新"];
    autoL.frame = NSMakeRect(14, 13, 140, 18);
    autoL.font = [NSFont systemFontOfSize:13.0];
    [tc addSubview:autoL];

    self.spinner = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(cw - 110, 14, 16, 16)];
    self.spinner.style = NSProgressIndicatorStyleSpinning;
    self.spinner.controlSize = NSControlSizeSmall;
    self.spinner.displayedWhenStopped = NO;
    [tc addSubview:self.spinner];

    self.checkButton = [NSButton buttonWithTitle:@"检查更新" target:self action:@selector(checkForUpdate:)];
    self.checkButton.bezelStyle = NSBezelStyleRounded;
    self.checkButton.controlSize = NSControlSizeSmall;
    self.checkButton.frame = NSMakeRect(cw - 88, 11, 74, 22);
    [tc addSubview:self.checkButton];

    // ── 2. 主更新卡片（macOS 27 原生「软件更新」风格） ────────────────────────
    NSBox *updCard = makeMacOS27Card(NSMakeRect(pad, 202, cw, 200));
    self.updCardBox = updCard;
    [bg addSubview:updCard];
    NSView *uc = updCard.contentView;

    NSImageView *icon = [[NSImageView alloc] initWithFrame:NSMakeRect(14, 144, 42, 42)];
    if (@available(macOS 11.0, *)) {
        NSImage *img = [NSImage imageWithSystemSymbolName:@"gear.badge" accessibilityDescription:@"UniXNU"];
        NSImageSymbolConfiguration *cfg = [NSImageSymbolConfiguration configurationWithPointSize:34 weight:NSFontWeightRegular];
        icon.image = [img imageWithSymbolConfiguration:cfg];
        icon.contentTintColor = [NSColor controlAccentColor];
    }
    [uc addSubview:icon];

    self.updateTitle = [NSTextField labelWithString:@"正在检查 UniXNU 更新…"];
    self.updateTitle.frame = NSMakeRect(66, 166, cw - 246, 20);
    self.updateTitle.font = [NSFont systemFontOfSize:14.0 weight:NSFontWeightSemibold];
    [uc addSubview:self.updateTitle];

    self.updateSize = [NSTextField labelWithString:[NSString stringWithFormat:@"Xiaomi Pad 7 (uke · %@ RAM)", detectedRamDisplayString()]];
    self.updateSize.frame = NSMakeRect(66, 146, cw - 246, 17);
    self.updateSize.font = [NSFont systemFontOfSize:11.5];
    self.updateSize.textColor = [NSColor secondaryLabelColor];
    self.updateSize.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [uc addSubview:self.updateSize];

    self.cloudBuildButton = [NSButton buttonWithTitle:@"云端构建" target:self action:@selector(triggerCloudBuild:)];
    self.cloudBuildButton.bezelStyle = NSBezelStyleRounded;
    self.cloudBuildButton.controlSize = NSControlSizeSmall;
    self.cloudBuildButton.frame = NSMakeRect(cw - 176, 152, 72, 26);
    self.cloudBuildButton.hidden = YES;
    [uc addSubview:self.cloudBuildButton];

    self.updateButton = [NSButton buttonWithTitle:@"立即更新" target:self action:@selector(startUpdate:)];
    self.updateButton.bezelStyle = NSBezelStyleRounded;
    self.updateButton.keyEquivalent = @"\r";
    self.updateButton.frame = NSMakeRect(cw - 98, 151, 84, 28);
    self.updateButton.enabled = NO;
    [uc addSubview:self.updateButton];

    [uc addSubview:makeSoftSep(NSMakeRect(14, 134, cw - 28, 0.5))];

    self.notesLabel = [NSTextField wrappingLabelWithString:@""];
    self.notesLabel.frame = NSMakeRect(14, 48, cw - 28, 78);
    self.notesLabel.font = [NSFont systemFontOfSize:12.0];
    self.notesLabel.textColor = [NSColor labelColor];
    self.notesLabel.maximumNumberOfLines = 5;
    self.notesLabel.lineBreakMode = NSLineBreakByWordWrapping;
    [uc addSubview:self.notesLabel];

    self.progressBar = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(14, 29, cw - 28, 10)];
    self.progressBar.style = NSProgressIndicatorStyleBar;
    self.progressBar.indeterminate = NO;
    self.progressBar.minValue = 0.0;
    self.progressBar.maxValue = 100.0;
    self.progressBar.hidden = YES;
    [uc addSubview:self.progressBar];

    self.progressLabel = [NSTextField labelWithString:@""];
    self.progressLabel.frame = NSMakeRect(14, 10, cw - 28, 16);
    self.progressLabel.font = [NSFont systemFontOfSize:11.5];
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    [uc addSubview:self.progressLabel];

    // ── 2.5 用户态组件更新卡片（对标 macOS「其他可用更新 / 系统组件更新」） ────
    NSBox *ulCard = makeMacOS27Card(NSMakeRect(pad, 202, cw, 68));
    ulCard.hidden = YES;
    self.userlandCardBox = ulCard;
    [bg addSubview:ulCard];
    NSView *ulc = ulCard.contentView;

    NSImageView *ulIcon = [[NSImageView alloc] initWithFrame:NSMakeRect(14, 18, 32, 32)];
    ulIcon.imageScaling = NSImageScaleProportionallyUpOrDown;
    self.userlandIconView = ulIcon;
    if (@available(macOS 11.0, *)) {
        NSImage *uimg = [NSImage imageWithSystemSymbolName:@"puzzlepiece.extension.fill" accessibilityDescription:@"用户态更新"];
        NSImageSymbolConfiguration *ucfg = [NSImageSymbolConfiguration configurationWithPointSize:24 weight:NSFontWeightRegular];
        ulIcon.image = [uimg imageWithSymbolConfiguration:ucfg];
        ulIcon.contentTintColor = [NSColor controlAccentColor];
    }
    [ulc addSubview:ulIcon];

    self.userlandTitle = [NSTextField labelWithString:@"其他可用更新"];
    self.userlandTitle.frame = NSMakeRect(56, 36, cw - 178, 18);
    self.userlandTitle.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightSemibold];
    self.userlandTitle.lineBreakMode = NSLineBreakByTruncatingTail;
    [ulc addSubview:self.userlandTitle];

    self.userlandSubtitle = [NSTextField labelWithString:@""];
    self.userlandSubtitle.frame = NSMakeRect(56, 16, cw - 178, 16);
    self.userlandSubtitle.font = [NSFont systemFontOfSize:11.5];
    self.userlandSubtitle.textColor = [NSColor secondaryLabelColor];
    self.userlandSubtitle.lineBreakMode = NSLineBreakByTruncatingTail;
    [ulc addSubview:self.userlandSubtitle];

    self.userlandInfoButton = [[NSButton alloc] initWithFrame:NSMakeRect(cw - 116, 23, 22, 22)];
    self.userlandInfoButton.bordered = NO;
    self.userlandInfoButton.bezelStyle = NSBezelStyleInline;
    self.userlandInfoButton.target = self;
    self.userlandInfoButton.action = @selector(showUserlandDetails:);
    self.userlandInfoButton.toolTip = @"查看用户态组件更新详情";
    if (@available(macOS 11.0, *)) {
        NSImage *uiImg = [NSImage imageWithSystemSymbolName:@"info.circle" accessibilityDescription:@"用户态详情"];
        NSImageSymbolConfiguration *uicfg = [NSImageSymbolConfiguration configurationWithPointSize:14.0 weight:NSFontWeightRegular];
        self.userlandInfoButton.image = [uiImg imageWithSymbolConfiguration:uicfg];
        self.userlandInfoButton.contentTintColor = [NSColor secondaryLabelColor];
    } else {
        self.userlandInfoButton.title = @"i";
    }
    [ulc addSubview:self.userlandInfoButton];

    self.userlandInstallButton = [NSButton buttonWithTitle:@"立即安装" target:self action:@selector(installUserlandUpdates:)];
    self.userlandInstallButton.bezelStyle = NSBezelStyleRounded;
    self.userlandInstallButton.controlSize = NSControlSizeSmall;
    self.userlandInstallButton.frame = NSMakeRect(cw - 88, 22, 74, 24);
    [ulc addSubview:self.userlandInstallButton];

    // ── 3. 底部配置卡片（更新通道 + LUN4 槽位/历史回退 + A/B 演练模式） ─────────
    NSBox *cfgCard = makeMacOS27Card(NSMakeRect(pad, 54, cw, 134));
    self.cfgCardBox = cfgCard;
    [bg addSubview:cfgCard];
    NSView *cc = cfgCard.contentView;

    NSTextField *chL = [NSTextField labelWithString:@"更新通道"];
    chL.frame = NSMakeRect(14, 101, 80, 18);
    chL.font = [NSFont systemFontOfSize:13.0];
    [cc addSubview:chL];

    self.channelPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(cw - 266, 97, 190, 24) pullsDown:NO];
    self.channelPopup.controlSize = NSControlSizeSmall;
    self.channelPopup.autoenablesItems = NO;
    [self.channelPopup addItemsWithTitles:@[
        self.localChannelUnlocked ? @"本地局域网源 (开发)" : @"本地局域网源 (已锁定)",
        @"稳定版 · Releases + 清单",
        @"快更版 · GitHub 标签/Linux",
        @"本机编译 · Xcode 增量构建"
    ]];
    NSInteger savedCh = [[NSUserDefaults standardUserDefaults] integerForKey:@"otaChannelIndex"];
    if (!self.localChannelUnlocked) {
        [self.channelPopup itemAtIndex:0].enabled = NO;
        NSInteger idx = (savedCh >= 1 && savedCh <= 3) ? savedCh : 1;
        [self.channelPopup selectItemAtIndex:idx];
    } else {
        NSInteger idx = (savedCh >= 0 && savedCh <= 3) ? savedCh : 1;
        [self.channelPopup selectItemAtIndex:idx];
    }
    self.lastChannelIndex = self.channelPopup.indexOfSelectedItem;
    self.channelPopup.target = self;
    self.channelPopup.action = @selector(channelChanged:);
    [cc addSubview:self.channelPopup];

    self.configRepoButton = [NSButton buttonWithTitle:@"配置…" target:self action:@selector(openGitHubConfig:)];
    self.configRepoButton.bezelStyle = NSBezelStyleRounded;
    self.configRepoButton.controlSize = NSControlSizeSmall;
    self.configRepoButton.frame = NSMakeRect(cw - 70, 98, 56, 22);
    [cc addSubview:self.configRepoButton];

    [cc addSubview:makeSoftSep(NSMakeRect(14, 89, cw - 28, 0.5))];

    NSTextField *slotL = [NSTextField labelWithString:@"UFS 启动槽位"];
    slotL.frame = NSMakeRect(14, 57, 94, 18);
    slotL.font = [NSFont systemFontOfSize:13.0];
    [cc addSubview:slotL];

    self.slotStatusLabel = [NSTextField labelWithString:@""];
    self.slotStatusLabel.frame = NSMakeRect(110, 57, cw - 208, 18);
    self.slotStatusLabel.alignment = NSTextAlignmentRight;
    self.slotStatusLabel.font = [NSFont systemFontOfSize:12.0];
    self.slotStatusLabel.textColor = [NSColor secondaryLabelColor];
    [cc addSubview:self.slotStatusLabel];
    [self refreshSlotStatus];

    self.historyButton = [NSButton buttonWithTitle:@"历史回退…" target:self action:@selector(openHistoryRollback:)];
    self.historyButton.bezelStyle = NSBezelStyleRounded;
    self.historyButton.controlSize = NSControlSizeSmall;
    self.historyButton.frame = NSMakeRect(cw - 92, 55, 78, 22);
    [cc addSubview:self.historyButton];

    [cc addSubview:makeSoftSep(NSMakeRect(14, 45, cw - 28, 0.5))];

    NSTextField *abL = [NSTextField labelWithString:@"A/B 演练模式"];
    abL.frame = NSMakeRect(14, 13, 120, 18);
    abL.font = [NSFont systemFontOfSize:13.0];
    [cc addSubview:abL];

    self.diagExportButton = [NSButton buttonWithTitle:@"导出诊断…" target:self action:@selector(exportDiagnostics:)];
    self.diagExportButton.bezelStyle = NSBezelStyleRounded;
    self.diagExportButton.controlSize = NSControlSizeSmall;
    self.diagExportButton.frame = NSMakeRect(cw - 148, 11, 82, 22);
    self.diagExportButton.toolTip = @"导出脱敏的系统与用户态组件健康诊断报告到桌面";
    [cc addSubview:self.diagExportButton];

    self.dryRunSwitch = [[NSSwitch alloc] initWithFrame:NSMakeRect(cw - 54, 11, 40, 22)];
    self.dryRunSwitch.state = NSControlStateValueOn;
    self.dryRunSwitch.target = self;
    self.dryRunSwitch.action = @selector(dryRunToggled:);
    [cc addSubview:self.dryRunSwitch];

    // ── 4. 底部注释（可点击 GitHub 作者链接 + 免费防骗声明） ───────────────────
    NSButton *authorBtn = [[NSButton alloc] initWithFrame:NSMakeRect(pad, 28, cw, 18)];
    authorBtn.bordered = NO;
    authorBtn.bezelStyle = NSBezelStyleInline;
    authorBtn.target = self;
    authorBtn.action = @selector(openAuthorGitHub:);
    authorBtn.toolTip = @"打开 https://github.com/TongHuaQWQ/UniXNU-Updater";
    NSMutableParagraphStyle *aps = [[NSMutableParagraphStyle alloc] init];
    aps.alignment = NSTextAlignmentCenter;
    authorBtn.attributedTitle = [[NSAttributedString alloc] initWithString:@"GitHub · @TongHuaQWQ"
                                                                attributes:@{
        NSFontAttributeName: [NSFont systemFontOfSize:11.0 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: [NSColor linkColor],
        NSParagraphStyleAttributeName: aps
    }];
    [bg addSubview:authorBtn];

    NSTextField *freeNote = [NSTextField labelWithString:@"本软件完全免费开源，请勿付费购买，谨防上当受骗"];
    freeNote.frame = NSMakeRect(pad, 10, cw, 15);
    freeNote.alignment = NSTextAlignmentCenter;
    freeNote.font = [NSFont systemFontOfSize:10.5];
    freeNote.textColor = [NSColor tertiaryLabelColor];
    [bg addSubview:freeNote];

    [self updateChannelUI];
}

- (IBAction)openAuthorGitHub:(id)sender {
    [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://github.com/TongHuaQWQ/UniXNU-Updater"]];
}

- (void)setUserlandCardVisible:(BOOL)visible {
    BOOL wasVisible = !self.userlandCardBox.hidden;
    if (wasVisible == visible) return;
    const CGFloat pad = 18.0, cw = 460.0;
    const CGFloat newH = visible ? 620.0 : 538.0;
    NSRect wf = self.window.frame;
    CGFloat dh = newH - wf.size.height;
    wf.origin.y -= dh;
    wf.size.height = newH;
    self.userlandCardBox.hidden = !visible;
    [self.window setFrame:wf display:YES animate:YES];
    self.window.contentView.frame = NSMakeRect(0, 0, 496.0, newH);
    const CGFloat topY = newH - 36.0;
    self.topCardBox.frame = NSMakeRect(pad, topY - 88.0, cw, 88.0);
    self.updCardBox.frame = NSMakeRect(pad, visible ? 284.0 : 202.0, cw, 200.0);
    self.userlandCardBox.frame = NSMakeRect(pad, 202.0, cw, 68.0);
    self.cfgCardBox.frame = NSMakeRect(pad, 54.0, cw, 134.0);
}

static BOOL isAllowedBundleStageExecRel(NSString *rel) {
    return [rel isKindOfClass:[NSString class]] &&
           [rel isEqualToString:@"Contents/MacOS/NativeAdrenoMetalV2"];
}

static NSString *activeSystemMetalV2ExecPath(NSString *execRel) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *rel = isAllowedBundleStageExecRel(execRel) ? execRel : @"Contents/MacOS/NativeAdrenoMetalV2";
    NSArray<NSString *> *candidates = @[
        [@"/System/Library/Extensions/NativeAdrenoMetalV2.bundle" stringByAppendingPathComponent:rel],
        [@"/Library/GPUBundles/NativeAdrenoMetalV2.bundle" stringByAppendingPathComponent:rel],
    ];
    for (NSString *p in candidates) {
        if ([fm fileExistsAtPath:p]) return p;
    }
    return nil;
}

- (void)evaluateUserlandUpdatesFromManifest:(NSDictionary *)json {
    NSMutableArray<NSDictionary *> *combined = [NSMutableArray array];
    NSMutableSet<NSString *> *seenKeys = [NSMutableSet set];
    void (^appendItems)(NSArray *) = ^(NSArray *arr) {
        if (![arr isKindOfClass:[NSArray class]]) return;
        for (NSDictionary *it in arr) {
            if (![it isKindOfClass:[NSDictionary class]]) continue;
            NSString *k = it[@"id"] ?: (it[@"install_path"] ?: (it[@"bundle_name"] ?: it[@"name"]));
            if ([k isKindOfClass:[NSString class]] && k.length > 0) {
                if ([seenKeys containsObject:k]) continue;
                [seenKeys addObject:k];
            }
            [combined addObject:it];
        }
    };
    if (self.updaterSelfUpdateItem) {
        appendItems(@[self.updaterSelfUpdateItem]);
    }
    if (self.doctorUpdateItem) {
        appendItems(@[self.doctorUpdateItem]);
    }
    appendItems(json[@"userland_updates"]);
    if ([self isGitHubChannelSelected]) {
        if (self.standaloneUserlandItems.count > 0) {
            appendItems(self.standaloneUserlandItems);
        }
    }
    // The upstream changelog is Ed25519-signed and public: show its userland OTA entries
    // in every channel, independent of the personal repo/PAT or a successful CI run.
    if ([self.upstreamChangelogJson isKindOfClass:[NSDictionary class]]) {
        appendItems(self.upstreamChangelogJson[@"userland_updates"]);
    }
    if ([self.officialUserlandUpdates isKindOfClass:[NSArray class]]) {
        appendItems(self.officialUserlandUpdates);
    }

    if (combined.count == 0) {
        self.pendingUserlandUpdates = nil;
        [self setUserlandCardVisible:NO];
        return;
    }
    NSDictionary<NSString *, NSString *> *localVers = loadLocalComponentVersions();
    NSSet<NSString *> *devSuppress = loadLocalDevSuppressSet();
    NSMutableDictionary<NSString *, NSString *> *catalogVers = [NSMutableDictionary dictionary];
    NSArray *catComps = [self.upstreamCatalogJson isKindOfClass:[NSDictionary class]] ? self.upstreamCatalogJson[@"components"] : nil;
    if ([catComps isKindOfClass:[NSArray class]]) {
        for (NSDictionary *cc in catComps) {
            if (![cc isKindOfClass:[NSDictionary class]]) continue;
            NSString *cid = [cc[@"id"] isKindOfClass:[NSString class]] ? cc[@"id"] : @"";
            NSString *cver = [cc[@"version"] isKindOfClass:[NSString class]] ? cc[@"version"] : @"";
            if (cid.length > 0 && isSemVerString(cver)) catalogVers[cid] = cver;
        }
    }
    NSMutableDictionary<NSString *, NSDictionary *> *mandatoryMap = [NSMutableDictionary dictionary];
    void (^collectRequired)(id) = ^(id reqArr) {
        if (![reqArr isKindOfClass:[NSArray class]]) return;
        for (NSDictionary *req in reqArr) {
            if (![req isKindOfClass:[NSDictionary class]]) continue;
            NSString *rid = [req[@"id"] isKindOfClass:[NSString class]] ? req[@"id"] : @"";
            if (rid.length > 0 && !mandatoryMap[rid]) mandatoryMap[rid] = req;
        }
    };
    if ([self.upstreamChangelogJson isKindOfClass:[NSDictionary class]] && [self.upstreamChangelogJson[@"latest"] isKindOfClass:[NSDictionary class]]) {
        collectRequired(self.upstreamChangelogJson[@"latest"][@"required_userland"]);
    }
    if ([self.officialChangelogJson isKindOfClass:[NSDictionary class]] && [self.officialChangelogJson[@"latest"] isKindOfClass:[NSDictionary class]]) {
        collectRequired(self.officialChangelogJson[@"latest"][@"required_userland"]);
    }
    if ([self.upstreamCatalogJson isKindOfClass:[NSDictionary class]] &&
        [self.upstreamCatalogJson[@"channels"] isKindOfClass:[NSDictionary class]] &&
        [self.upstreamCatalogJson[@"channels"][@"stable"] isKindOfClass:[NSDictionary class]]) {
        collectRequired(self.upstreamCatalogJson[@"channels"][@"stable"][@"required_userland"]);
    }

    NSMutableArray<NSDictionary *> *pending = [NSMutableArray array];
    for (NSDictionary *rawItem in combined) {
        if (![rawItem isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *item = rawItem;
        NSString *compId = [item[@"id"] isKindOfClass:[NSString class]] ? item[@"id"] : @"";
        NSString *path = item[@"install_path"] ?: @"";
        NSString *wantSha = [item[@"sha256"] lowercaseString] ?: @"";
        NSString *kind = item[@"kind"] ?: @"file";
        if (compId.length > 0 && ![kind isEqualToString:@"app_self_update"] && [devSuppress containsObject:compId]) {
            continue; // Root-owned developer suppression via component-versions.json "dev_suppress"
        }
        NSString *localVer = (compId.length > 0 && [localVers[compId] isKindOfClass:[NSString class]]) ? localVers[compId] : @"";
        NSString *remoteSemVer = isSemVerString(item[@"version"]) ? item[@"version"] : (catalogVers[compId] ?: @"");
        BOOL onDisk = NO;

        if ([kind isEqualToString:@"app_self_update"]) {
            NSString *remoteVer = item[@"version"] ?: @"";
            if (remoteVer.length == 0 || compareSemVer(remoteVer, appBundleVersionString()) != NSOrderedDescending) {
                continue; // Already running same or newer UniXNU Updater
            }
        } else if ([kind isEqualToString:@"app_zip"]) {
            if (path.length == 0) continue;
            onDisk = [[NSFileManager defaultManager] fileExistsAtPath:path];
            NSString *remoteVer = item[@"version"] ?: @"";
            if (onDisk) {
                NSString *diskVer = installedAppBundleVersionString(path);
                if (isSemVerString(diskVer) && isSemVerString(remoteVer) &&
                    compareSemVer(remoteVer, diskVer) != NSOrderedDescending) {
                    continue; // Installed app bundle is already same or newer version
                }
                if (isSemVerString(localVer) && isSemVerString(remoteVer) &&
                    compareSemVer(localVer, remoteVer) != NSOrderedAscending) {
                    continue; // Local component-versions.json is >= remote version
                }
            }
        } else if ([kind isEqualToString:@"uefi_boot_zip"]) {
            onDisk = YES;
            NSString *artId = [NSString stringWithFormat:@"%@", item[@"artifact_id"] ?: @""];
            NSString *flashedUefiId = [[NSUserDefaults standardUserDefaults] stringForKey:@"installedUefiArtifactId"] ?: @"";
            NSString *uefiVer = catalogVers[@"uefi-unified"] ?: remoteSemVer;
            NSString *uefiLocal = localVers[@"uefi-unified"] ?: localVer;
            if (isSemVerString(uefiLocal) && isSemVerString(uefiVer) &&
                compareSemVer(uefiLocal, uefiVer) != NSOrderedAscending) {
                continue; // Local component-versions.json is >= remote version
            }
            if (artId.length > 0 && ![artId isEqualToString:@"0"] && [artId isEqualToString:flashedUefiId]) {
                continue; // Already flashed/staged this exact UEFI artifact
            }
        } else if ([kind isEqualToString:@"auth_store_zip"]) {
            NSString *artId = [NSString stringWithFormat:@"%@", item[@"artifact_id"] ?: @""];
            NSString *installedArtId = [[NSUserDefaults standardUserDefaults] stringForKey:@"installedAuthStoreArtifactId"] ?: @"";
            NSString *dylibPath = @"/Library/Application Support/UniXNU/AppleAuthStore/libunixnu_apple_auth_store.dylib";
            BOOL allPresent = [[NSFileManager defaultManager] fileExistsAtPath:dylibPath] &&
                              [[NSFileManager defaultManager] fileExistsAtPath:@"/usr/local/bin/unixnu-anisetted"] &&
                              [[NSFileManager defaultManager] fileExistsAtPath:@"/usr/local/bin/unixnu-sapd"] &&
                              [[NSFileManager defaultManager] fileExistsAtPath:@"/usr/local/bin/unixnu-nacd"];
            onDisk = allPresent;
            if (allPresent && isSemVerString(localVer) && isSemVerString(remoteSemVer) &&
                compareSemVer(localVer, remoteSemVer) != NSOrderedAscending) {
                continue; // Local component-versions.json is >= remote version (dev or already installed)
            }
            if (allPresent && artId.length > 0 && ![artId isEqualToString:@"0"] && [artId isEqualToString:installedArtId]) {
                continue; // Already installed this exact AppleAuthStore artifact (dylib + anisetted + sapd)
            }
            if (allPresent) {
                NSString *diskSha = [[sha256OfFile(dylibPath) lowercaseString] ?: @"" copy];
                NSString *lastOtaSha = [[[NSUserDefaults standardUserDefaults] stringForKey:@"installedAuthStoreDylibSha256"] lowercaseString] ?: @"";
                if (diskSha.length == 64 && lastOtaSha.length == 64 && ![diskSha isEqualToString:lastOtaSha]) {
                    NSMutableDictionary *mut = [item mutableCopy];
                    mut[@"local_dev_override"] = @YES;
                    item = mut;
                }
            }
        } else if ([kind isEqualToString:@"workflow_dispatch"]) {
            NSString *wf = item[@"workflow"] ?: @"";
            if (wf.length == 0) continue;
            if (compId.length > 0 && isSemVerString(localVer) && isSemVerString(remoteSemVer) &&
                compareSemVer(localVer, remoteSemVer) != NSOrderedAscending) {
                BOOL presentOnDisk = ([compId isEqualToString:@"apple-auth-store"] &&
                                      [[NSFileManager defaultManager] fileExistsAtPath:@"/Library/Application Support/UniXNU/AppleAuthStore/libunixnu_apple_auth_store.dylib"] &&
                                      [[NSFileManager defaultManager] fileExistsAtPath:@"/usr/local/bin/unixnu-nacd"]) ||
                                     ([compId isEqualToString:@"nativemetal-v2"] && activeSystemMetalV2ExecPath(nil) != nil) ||
                                     [compId isEqualToString:@"uefi-unified"] || [compId isEqualToString:@"uke-uefi"];
                if (presentOnDisk) continue;
            }
        } else if ([kind isEqualToString:@"bundle_stage"]) {
            NSString *artId = [NSString stringWithFormat:@"%@", item[@"artifact_id"] ?: @""];
            NSString *stagedArtId = [[NSUserDefaults standardUserDefaults] stringForKey:@"stagedMetalV2ArtifactId"] ?: @"";
            NSString *bundleName = item[@"bundle_name"] ?: @"NativeAdrenoMetalV2.bundle";
            NSString *execRel = isAllowedBundleStageExecRel(item[@"executable_relpath"])
                ? item[@"executable_relpath"] : @"Contents/MacOS/NativeAdrenoMetalV2";
            NSString *stagedExec = [[userStageDir() stringByAppendingPathComponent:bundleName] stringByAppendingPathComponent:execRel];
            BOOL bundlePresent = [[NSFileManager defaultManager] fileExistsAtPath:stagedExec];
            BOOL sysPresent = (activeSystemMetalV2ExecPath(execRel) != nil);
            onDisk = (bundlePresent || sysPresent);
            NSString *gpuLocal = localVers[@"nativemetal-v2"] ?: localVer;
            NSString *gpuRemote = catalogVers[@"nativemetal-v2"] ?: remoteSemVer;
            if (onDisk && isSemVerString(gpuLocal) && isSemVerString(gpuRemote) &&
                compareSemVer(gpuLocal, gpuRemote) != NSOrderedAscending) {
                continue; // Local component-versions.json is >= remote version
            }
            // 1. Compare against currently loaded system GPU bundle first
            if (wantSha.length == 64) {
                NSString *sysExec = activeSystemMetalV2ExecPath(execRel);
                if (sysExec) {
                    NSString *sysSha = [[sha256OfFile(sysExec) lowercaseString] ?: @"" copy];
                    if ([sysSha isEqualToString:wantSha]) continue; // Already running this exact GPU driver
                }
            }
            // 2. Compare against already verified & staged (or installed system) bundle
            if ((bundlePresent || sysPresent) && artId.length > 0 && ![artId isEqualToString:@"0"] && [artId isEqualToString:stagedArtId]) {
                continue; // Already downloaded, verified, and staged/installed this exact artifact
            }
            if (bundlePresent && wantSha.length == 64) {
                NSString *diskSha = [[sha256OfFile(stagedExec) lowercaseString] ?: @"" copy];
                if ([diskSha isEqualToString:wantSha]) continue;
            }
        } else {
            if (path.length == 0) continue;
            onDisk = [[NSFileManager defaultManager] fileExistsAtPath:path];
            if (onDisk && isSemVerString(localVer) && isSemVerString(remoteSemVer) &&
                compareSemVer(localVer, remoteSemVer) != NSOrderedAscending) {
                continue; // Local component-versions.json is >= remote version
            }
            NSString *diskSha = [[sha256OfFile(path) lowercaseString] ?: @"" copy];
            if (wantSha.length == 64 && [diskSha isEqualToString:wantSha]) {
                continue; // Already up to date on disk!
            }
        }

        if (!onDisk && ![kind isEqualToString:@"app_self_update"] && ![kind isEqualToString:@"uefi_boot_zip"]) {
            NSMutableDictionary *mut = [item mutableCopy];
            mut[@"missing_on_disk"] = @YES;
            if (![mut[@"tier"] isKindOfClass:[NSString class]]) {
                if ([compId isEqualToString:@"apple-auth-store"] || [compId isEqualToString:@"nativemetal-v2"]) {
                    mut[@"tier"] = @"recommended";
                }
            }
            item = mut;
        }

        // Check if this component is mandatory with the current kernel major update
        NSDictionary *reqRule = (compId.length > 0) ? mandatoryMap[compId] : nil;
        if (reqRule) {
            NSString *minVer = [reqRule[@"min_version"] isKindOfClass:[NSString class]] ? reqRule[@"min_version"] : @"";
            BOOL needsMandatory = !onDisk || !isSemVerString(localVer) ||
                                  (isSemVerString(minVer) && compareSemVer(localVer, minVer) == NSOrderedAscending);
            if (needsMandatory) {
                NSMutableDictionary *mut = [item mutableCopy];
                mut[@"mandatory_with_kernel"] = @YES;
                mut[@"local_dev_override"] = @NO;
                mut[@"default_unchecked"] = @NO;
                if ([reqRule[@"reason"] isKindOfClass:[NSString class]]) {
                    mut[@"mandatory_reason"] = reqRule[@"reason"];
                }
                item = mut;
            }
        }
        [pending addObject:item];
    }

    // Health check 1: detect installed LaunchDaemons that are NOT loaded in launchd (e.g. AI copied files without bootstrap)
    if (self.unloadedDaemonLabels.count > 0) {
        NSArray<NSDictionary *> *daemonSpecs = @[
            @{ @"label": @"com.uke.sep-sync", @"name": @"修复未启动服务：MinimalAppleSEP 密码同步", @"tier": @"required", @"category": @"sep" },
            @{ @"label": @"com.uke.rotationsync", @"name": @"修复未启动服务：四向自动旋转", @"tier": @"recommended", @"category": @"rotation" },
            @{ @"label": @"org.unixnu.dynamic-island", @"name": @"修复未启动服务：灵动岛守护", @"tier": @"recommended", @"category": @"npu" },
        ];
        NSFileManager *hfm = [NSFileManager defaultManager];
        for (NSDictionary *sp in daemonSpecs) {
            NSString *lbl = sp[@"label"];
            if (![self.unloadedDaemonLabels containsObject:lbl]) continue;
            NSString *repairId = [NSString stringWithFormat:@"repair-%@", lbl];
            if ([devSuppress containsObject:repairId] || [devSuppress containsObject:lbl]) continue;
            NSString *plistPath = [NSString stringWithFormat:@"/Library/LaunchDaemons/%@.plist", lbl];
            if (![hfm fileExistsAtPath:plistPath]) continue;
            // Skip if a file update for this plist is already in pending (installing it will auto-bootstrap)
            BOOL alreadyQueued = NO;
            for (NSDictionary *pItem in pending) {
                if ([[pItem[@"install_path"] description] isEqualToString:plistPath]) {
                    alreadyQueued = YES;
                    break;
                }
            }
            if (!alreadyQueued) {
                [pending addObject:@{
                    @"id": [NSString stringWithFormat:@"repair-%@", lbl],
                    @"name": sp[@"name"],
                    @"version": @"服务未加载",
                    @"tier": sp[@"tier"],
                    @"kind": @"repair_service",
                    @"service_label": lbl,
                    @"category": sp[@"category"],
                    @"missing_on_disk": @YES,
                    @"size_bytes": @0,
                    @"notes": [NSString stringWithFormat:@"检测到 %@ 已安装但未加载到 launchd，点击一键即可 bootstrap + kickstart 恢复生效（无需重新下载）。", lbl],
                }];
            }
        }
    }

    // Health check 2: when personal Fork/PAT is not yet configured and AppleAuthStore 4-piece stack is missing,
    // surface a gentle setup hint so first-time users know they can enable Apple ID / App Store / iCloud.
    BOOL hasAuthInPending = NO;
    for (NSDictionary *pItem in pending) {
        if ([[pItem[@"id"] description] isEqualToString:@"apple-auth-store"]) {
            hasAuthInPending = YES;
            break;
        }
    }
    if (!hasAuthInPending &&
        ![devSuppress containsObject:@"apple-auth-store"] &&
        ![devSuppress containsObject:@"apple-auth-store-setup-hint"] &&
        ([self ghUserRepo].length == 0 || loadGitHubPAT().length == 0)) {
        NSFileManager *afm = [NSFileManager defaultManager];
        BOOL authComplete = [afm fileExistsAtPath:@"/Library/Application Support/UniXNU/AppleAuthStore/libunixnu_apple_auth_store.dylib"] &&
                            [afm fileExistsAtPath:@"/usr/local/bin/unixnu-anisetted"] &&
                            [afm fileExistsAtPath:@"/usr/local/bin/unixnu-sapd"] &&
                            [afm fileExistsAtPath:@"/usr/local/bin/unixnu-nacd"];
        if (!authComplete) {
            [pending addObject:@{
                @"id": @"apple-auth-store-setup-hint",
                @"name": @"AppleAuthStore 四件套（Apple ID / App Store / iCloud）",
                @"version": @"需先配置仓库",
                @"tier": @"recommended",
                @"kind": @"setup_hint",
                @"category": @"sep",
                @"missing_on_disk": @YES,
                @"default_unchecked": @YES,
                @"size_bytes": @0,
                @"notes": @"本机缺少 AppleAuthStore 四件套。勾选并点击按钮将打开配置页面，填入你的个人 Fork 仓库与 PAT 后即可一键云端构建并安装。",
            }];
        }
    }

    self.pendingUserlandUpdates = pending;
    [self refreshUserlandCardUI];
}

- (void)refreshUserlandCardUI {
    NSArray<NSDictionary *> *pending = self.pendingUserlandUpdates;
    if (pending.count == 0) {
        [self setUserlandCardVisible:NO];
        return;
    }
    int64_t totalBytes = 0;
    for (NSDictionary *item in pending) {
        totalBytes += [item[@"size_bytes"] longLongValue];
    }
    NSDictionary *first = pending.firstObject;
    NSString *firstName = first[@"name"] ?: @"用户态组件";
    NSString *firstVer = first[@"version"] ?: @"";
    NSString *sizeStr = totalBytes >= 1048576
        ? [NSString stringWithFormat:@"%.1f MB", (double)totalBytes / 1048576.0]
        : [NSString stringWithFormat:@"%.0f KB", MAX(1.0, (double)totalBytes / 1024.0)];

    NSImage *catImg = nil;
    NSColor *catTint = nil;
    NSString *catLabel = nil;
    resolveUserlandCategoryVisual(first, pending.count > 1, &catImg, &catTint, &catLabel);
    if (catImg) {
        self.userlandIconView.image = catImg;
        self.userlandIconView.contentTintColor = catTint;
    }

    BOOL allStageOnly = YES;
    BOOL allDispatchOnly = YES;
    BOOL allSetupHintOnly = YES;
    BOOL hasDispatch = NO;
    BOOL hasSelfUpdate = NO;
    NSUInteger missingReqCount = 0;
    NSUInteger missingRecCount = 0;
    for (NSDictionary *item in pending) {
        NSString *k = item[@"kind"] ?: @"file";
        if (![k isEqualToString:@"bundle_stage"]) allStageOnly = NO;
        if (![k isEqualToString:@"workflow_dispatch"]) allDispatchOnly = NO;
        if (![k isEqualToString:@"setup_hint"]) allSetupHintOnly = NO;
        if ([k isEqualToString:@"workflow_dispatch"]) hasDispatch = YES;
        if ([k isEqualToString:@"app_self_update"]) hasSelfUpdate = YES;
        if ([item[@"missing_on_disk"] boolValue] && ![k isEqualToString:@"setup_hint"]) {
            NSString *tier = [item[@"tier"] isKindOfClass:[NSString class]] ? item[@"tier"] : @"";
            if ([tier isEqualToString:@"required"]) missingReqCount++;
            else if ([tier isEqualToString:@"recommended"] || [k isEqualToString:@"repair_service"]) missingRecCount++;
        }
    }
    NSUInteger missingImportantCount = missingReqCount + missingRecCount;
    if (missingImportantCount > 0 && !hasSelfUpdate) {
        self.userlandTitle.stringValue = missingReqCount > 0
            ? [NSString stringWithFormat:@"检测到缺少 %lu 项必装/推荐系统组件", (unsigned long)missingImportantCount]
            : [NSString stringWithFormat:@"检测到缺少 %lu 项推荐系统组件", (unsigned long)missingImportantCount];
        self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"包含 %@ 等 · 共 %lu 项可一键补齐（修复漏装或未启动服务）",
                                             firstName, (unsigned long)pending.count];
        self.userlandSubtitle.textColor = (missingReqCount > 0) ? [NSColor systemRedColor] : [NSColor systemOrangeColor];
        self.userlandInstallButton.title = @"一键补齐";
    } else if (pending.count == 1) {
        self.userlandTitle.stringValue = [NSString stringWithFormat:@"%@ · %@", catLabel ?: @"其他可用更新", firstName];
        if (allSetupHintOnly) {
            self.userlandSubtitle.stringValue = @"本机缺少 Apple ID 套件 · 点击右侧前往配置个人 Fork 与 PAT";
        } else if (allDispatchOnly) {
            self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"%@ · 点击右侧「触发构建」自动云端编译",
                                                firstVer.length ? firstVer : @"个人 Fork 尚未构建"];
        } else if (hasSelfUpdate) {
            self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"版本 %@ · %@ · 更新后自动重启本应用", firstVer, sizeStr];
        } else {
            self.userlandSubtitle.stringValue = allStageOnly
                ? [NSString stringWithFormat:@"版本 %@ · %@ · 校验暂存（需配套 trustcache）", firstVer, sizeStr]
                : [NSString stringWithFormat:@"版本 %@ · %@ · 免重启热更新", firstVer, sizeStr];
        }
        self.userlandSubtitle.textColor = allSetupHintOnly ? [NSColor systemOrangeColor] : [NSColor secondaryLabelColor];
        self.userlandInstallButton.title = allSetupHintOnly
            ? @"前往配置"
            : (allDispatchOnly ? @"触发构建" : (allStageOnly ? @"下载校验" : (hasSelfUpdate ? @"立即更新" : @"立即安装")));
    } else {
        self.userlandTitle.stringValue = [NSString stringWithFormat:@"其他可用更新（%lu 项组件）", (unsigned long)pending.count];
        if (allDispatchOnly) {
            self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"包含 %@ 等 · %@，可一键云端编译",
                                                firstName, firstVer.length ? firstVer : @"个人 Fork 尚未构建"];
        } else if (hasDispatch) {
            self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"包含 %@ 等 · 含待云端构建组件，点 ⓘ 可分别勾选", firstName];
        } else {
            self.userlandSubtitle.stringValue = allStageOnly
                ? [NSString stringWithFormat:@"包含 %@ 等 · 共 %@ · 校验暂存", firstName, sizeStr]
                : [NSString stringWithFormat:@"包含 %@ 等 · 共 %@ · 可一键更新", firstName, sizeStr];
        }
        self.userlandSubtitle.textColor = [NSColor secondaryLabelColor];
        self.userlandInstallButton.title = allDispatchOnly
            ? @"触发构建"
            : (allStageOnly ? @"下载校验" : @"立即安装");
    }
    self.userlandInstallButton.enabled = !self.userlandBusy;
    [self setUserlandCardVisible:YES];
}

- (void)refreshUserlandSheetSummary {
    NSUInteger selCount = 0;
    int64_t selBytes = 0;
    BOOL allStage = YES;
    BOOL allDispatch = YES;
    BOOL hasDispatch = NO;
    NSArray<NSDictionary *> *items = self.pendingUserlandUpdates;
    for (NSUInteger i = 0; i < self.userlandSheetCheckboxes.count && i < items.count; i++) {
        if (self.userlandSheetCheckboxes[i].state == NSControlStateValueOn) {
            selCount++;
            selBytes += [items[i][@"size_bytes"] longLongValue];
            NSString *k = items[i][@"kind"] ?: @"file";
            if (![k isEqualToString:@"bundle_stage"]) allStage = NO;
            if (![k isEqualToString:@"workflow_dispatch"]) allDispatch = NO;
            if ([k isEqualToString:@"workflow_dispatch"]) hasDispatch = YES;
        }
    }
    if (selCount == 0) {
        self.userlandSheetSummaryLabel.stringValue = @"未选择任何更新项";
        self.userlandSheetInstallButton.title = @"立即安装";
        self.userlandSheetInstallButton.enabled = NO;
    } else {
        NSString *sizeStr = selBytes >= 1048576
            ? [NSString stringWithFormat:@"%.1f MB", (double)selBytes / 1048576.0]
            : [NSString stringWithFormat:@"%.0f KB", MAX(1.0, (double)selBytes / 1024.0)];
        self.userlandSheetSummaryLabel.stringValue = allDispatch
            ? [NSString stringWithFormat:@"已选 %lu 项 · 将触发个人仓库云端构建", (unsigned long)selCount]
            : [NSString stringWithFormat:@"已选 %lu 项 · 共 %@", (unsigned long)selCount, sizeStr];
        self.userlandSheetInstallButton.title = allDispatch
            ? @"触发构建"
            : (hasDispatch ? @"安装并构建" : (allStage ? @"下载校验" : @"立即安装"));
        self.userlandSheetInstallButton.enabled = !self.userlandBusy;
    }
}

- (IBAction)userlandSheetCheckboxChanged:(id)sender {
    [self refreshUserlandSheetSummary];
}

- (IBAction)installSelectedFromUserlandSheet:(id)sender {
    NSMutableArray<NSDictionary *> *chosen = [NSMutableArray array];
    NSArray<NSDictionary *> *items = self.pendingUserlandUpdates;
    for (NSUInteger i = 0; i < self.userlandSheetCheckboxes.count && i < items.count; i++) {
        if (self.userlandSheetCheckboxes[i].state == NSControlStateValueOn) {
            [chosen addObject:items[i]];
        }
    }
    if (self.versionInfoSheet) {
        [self.window endSheet:self.versionInfoSheet];
        self.versionInfoSheet = nil;
    }
    if (chosen.count > 0) {
        [self installSelectedUserlandItems:chosen];
    }
}

- (IBAction)showUserlandDetails:(id)sender {
    if (self.pendingUserlandUpdates.count == 0) return;
    NSArray<NSDictionary *> *items = self.pendingUserlandUpdates;
    const CGFloat sw = 486.0, sh = 410.0, spad = 20.0, scw = sw - spad * 2.0;
    NSPanel *sheet = [[NSPanel alloc] initWithContentRect:NSMakeRect(0, 0, sw, sh)
                                                styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskFullSizeContentView)
                                                  backing:NSBackingStoreBuffered
                                                    defer:NO];
    sheet.titlebarAppearsTransparent = YES;
    sheet.titleVisibility = NSWindowTitleHidden;
    self.versionInfoSheet = sheet;

    NSVisualEffectView *vfx = [[NSVisualEffectView alloc] initWithFrame:NSMakeRect(0, 0, sw, sh)];
    vfx.material = NSVisualEffectMaterialSheet;
    vfx.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    vfx.state = NSVisualEffectStateActive;
    sheet.contentView = vfx;

    NSTextField *t = [NSTextField labelWithString:@"可用更新"];
    t.frame = NSMakeRect(spad, sh - 38, scw, 22);
    t.font = [NSFont systemFontOfSize:16.0 weight:NSFontWeightBold];
    [vfx addSubview:t];

    NSTextField *sub = [NSTextField labelWithString:@"选择要安装的软件更新和系统组件"];
    sub.frame = NSMakeRect(spad, sh - 58, scw, 16);
    sub.font = [NSFont systemFontOfSize:12.0];
    sub.textColor = [NSColor secondaryLabelColor];
    [vfx addSubview:sub];

    NSBox *card = makeMacOS27Card(NSMakeRect(spad, 56, scw, sh - 124));
    [vfx addSubview:card];

    CGFloat svW = scw - 8.0, svH = sh - 132.0;
    NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(4, 4, svW, svH)];
    sv.hasVerticalScroller = YES;
    sv.autohidesScrollers = YES;
    sv.drawsBackground = NO;
    sv.borderType = NSNoBorder;

    const CGFloat rowH = 84.0;
    CGFloat docH = MAX(svH, rowH * (CGFloat)items.count);
    FlippedClipDocumentView *doc = [[FlippedClipDocumentView alloc] initWithFrame:NSMakeRect(0, 0, svW - 14.0, docH)];
    NSMutableArray<NSButton *> *cbs = [NSMutableArray arrayWithCapacity:items.count];

    for (NSUInteger i = 0; i < items.count; i++) {
        NSDictionary *item = items[i];
        CGFloat y = rowH * (CGFloat)i;
        NSView *row = [[FlippedClipDocumentView alloc] initWithFrame:NSMakeRect(0, y, svW - 14.0, rowH)];

        BOOL isLocalDev = [item[@"local_dev_override"] boolValue];
        BOOL isDefUnchecked = [item[@"default_unchecked"] boolValue];
        BOOL isWfDispatch = [item[@"kind"] isEqualToString:@"workflow_dispatch"];
        BOOL isMandatory = [item[@"mandatory_with_kernel"] boolValue];
        NSButton *cb = [NSButton checkboxWithTitle:@"" target:self action:@selector(userlandSheetCheckboxChanged:)];
        cb.frame = NSMakeRect(12, 32, 20, 20);
        cb.state = isMandatory ? NSControlStateValueOn : ((isLocalDev || isDefUnchecked) ? NSControlStateValueOff : NSControlStateValueOn);
        cb.enabled = !isMandatory;
        cb.tag = (NSInteger)i;
        [row addSubview:cb];
        [cbs addObject:cb];

        NSImage *iconImg = nil;
        NSColor *iconTint = nil;
        NSString *catLabel = nil;
        resolveUserlandCategoryVisual(item, NO, &iconImg, &iconTint, &catLabel);
        NSImageView *iv = [[NSImageView alloc] initWithFrame:NSMakeRect(38, 24, 34, 34)];
        iv.imageScaling = NSImageScaleProportionallyUpOrDown;
        iv.image = iconImg;
        iv.contentTintColor = iconTint;
        [row addSubview:iv];

        NSString *name = item[@"name"] ?: @"组件";
        NSString *ver  = item[@"version"] ?: @"";
        int64_t bytes = [item[@"size_bytes"] longLongValue];
        NSString *szStr = isWfDispatch
            ? @"云端构建"
            : (bytes >= 1048576
                ? [NSString stringWithFormat:@"%.1f MB", (double)bytes / 1048576.0]
                : [NSString stringWithFormat:@"%.0f KB", MAX(1.0, (double)bytes / 1024.0)]);

        CGFloat textX = 82.0, textW = (svW - 14.0) - textX - 12.0;
        NSTextField *nameL = [NSTextField labelWithString:name];
        nameL.frame = NSMakeRect(textX, 10, textW, 18);
        nameL.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightSemibold];
        nameL.lineBreakMode = NSLineBreakByTruncatingTail;
        [row addSubview:nameL];

        BOOL isMissingOnDisk = [item[@"missing_on_disk"] boolValue];
        NSString *itemTier = [item[@"tier"] isKindOfClass:[NSString class]] ? item[@"tier"] : @"";
        NSString *itemKind = item[@"kind"] ?: @"file";
        NSString *itemPath = item[@"install_path"] ?: @"";
        BOOL isRepairSvc = [itemKind isEqualToString:@"repair_service"];
        BOOL isSetupHint = [itemKind isEqualToString:@"setup_hint"];
        NSString *metaStr = ver.length
            ? [NSString stringWithFormat:@"%@ · %@ · %@", catLabel ?: @"组件", ver, isRepairSvc ? @"本地修复" : (isSetupHint ? @"引导配置" : szStr)]
            : [NSString stringWithFormat:@"%@ · %@", catLabel ?: @"组件", isRepairSvc ? @"本地修复" : (isSetupHint ? @"引导配置" : szStr)];
        if (isMandatory) {
            metaStr = [metaStr stringByAppendingString:@" · 随内核强制更新"];
        } else if (isRepairSvc) {
            metaStr = [metaStr stringByAppendingString:@" · 服务未启动（点击一键拉起）"];
        } else if (isMissingOnDisk && [itemTier isEqualToString:@"required"]) {
            metaStr = [metaStr stringByAppendingString:@" · 本机缺失（必装）"];
        } else if (isMissingOnDisk && [itemTier isEqualToString:@"recommended"]) {
            metaStr = [metaStr stringByAppendingString:@" · 本机缺失（推荐）"];
        } else if (isLocalDev) {
            metaStr = [metaStr stringByAppendingString:@" · 本地开发版（默认不覆盖）"];
        }
        BOOL itemNeedsReboot = [itemKind isEqualToString:@"uefi_boot_zip"] ||
                               [itemKind isEqualToString:@"auth_store_zip"] ||
                               [itemKind isEqualToString:@"bundle_stage"] ||
                               [itemPath isEqualToString:@"/private/var/ngpu/npu/bin/uke-bind-mount"];
        if (itemNeedsReboot) {
            metaStr = [metaStr stringByAppendingString:@" · 需重启生效"];
        }
        NSTextField *metaL = [NSTextField labelWithString:metaStr];
        metaL.frame = NSMakeRect(textX, 29, textW, 15);
        metaL.font = [NSFont systemFontOfSize:11.0 weight:NSFontWeightMedium];
        BOOL isRedBadge = isMandatory || (isMissingOnDisk && [itemTier isEqualToString:@"required"]);
        BOOL isOrangeBadge = isLocalDev || isWfDispatch || isRepairSvc || isSetupHint || (isMissingOnDisk && [itemTier isEqualToString:@"recommended"]);
        metaL.textColor = isRedBadge ? [NSColor systemRedColor] : (isOrangeBadge ? [NSColor systemOrangeColor] : [NSColor secondaryLabelColor]);
        metaL.lineBreakMode = NSLineBreakByTruncatingTail;
        [row addSubview:metaL];

        NSString *desc = item[@"notes"] ?: @"优化与稳定性修复";
        if (isMandatory) {
            NSString *mReason = [item[@"mandatory_reason"] isKindOfClass:[NSString class]] ? item[@"mandatory_reason"] : @"";
            desc = mReason.length > 0
                ? [NSString stringWithFormat:@"【必装配套】%@ · %@", mReason, desc]
                : [NSString stringWithFormat:@"【必装配套】此内核大更新要求同步更新该组件。%@", desc];
        } else if (isLocalDev) {
            desc = [NSString stringWithFormat:@"检测到本地开发修改版，已默认取消勾选以防误覆盖；勾选可切回云端版。%@", desc];
        }
        if ([item[@"kind"] isEqualToString:@"bundle_stage"]) {
            NSString *sysExec = activeSystemMetalV2ExecPath(item[@"executable_relpath"]);
            NSString *sysSha = sysExec ? [sha256OfFile(sysExec) lowercaseString] : nil;
            if (sysSha.length >= 8) {
                desc = [NSString stringWithFormat:@"当前系统 %@… · %@", [sysSha substringToIndex:8], desc];
            }
        }
        NSTextField *descL = [NSTextField wrappingLabelWithString:desc];
        descL.frame = NSMakeRect(textX, 46, textW, 32);
        descL.font = [NSFont systemFontOfSize:11.0];
        descL.textColor = [NSColor tertiaryLabelColor];
        descL.maximumNumberOfLines = 2;
        descL.lineBreakMode = NSLineBreakByTruncatingTail;
        [row addSubview:descL];

        if (i + 1 < items.count) {
            [row addSubview:makeSoftSep(NSMakeRect(38, rowH - 1.0, (svW - 14.0) - 50.0, 0.5))];
        }
        [doc addSubview:row];
    }
    sv.documentView = doc;
    [card.contentView addSubview:sv];
    self.userlandSheetCheckboxes = cbs;

    NSTextField *sumL = [NSTextField labelWithString:@""];
    sumL.frame = NSMakeRect(spad, 18, scw - 188, 18);
    sumL.font = [NSFont systemFontOfSize:11.5];
    sumL.textColor = [NSColor secondaryLabelColor];
    [vfx addSubview:sumL];
    self.userlandSheetSummaryLabel = sumL;

    NSButton *cancelBtn = [NSButton buttonWithTitle:@"取消" target:self action:@selector(closeVersionInfoSheet:)];
    cancelBtn.bezelStyle = NSBezelStyleRounded;
    cancelBtn.keyEquivalent = @"\033";
    cancelBtn.frame = NSMakeRect(sw - spad - 172, 14, 76, 28);
    [vfx addSubview:cancelBtn];

    NSButton *instBtn = [NSButton buttonWithTitle:@"立即安装" target:self action:@selector(installSelectedFromUserlandSheet:)];
    instBtn.bezelStyle = NSBezelStyleRounded;
    instBtn.keyEquivalent = @"\r";
    instBtn.frame = NSMakeRect(sw - spad - 88, 14, 88, 28);
    [vfx addSubview:instBtn];
    self.userlandSheetInstallButton = instBtn;

    [self refreshUserlandSheetSummary];
    [self.window beginSheet:sheet completionHandler:nil];
}

static BOOL isAllowedUserlandInstallPath(NSString *path) {
    if (![path isKindOfClass:[NSString class]]) return NO;
    // Strict exact-path allowlist (only genuine userland components that cannot live in-kernel).
    static NSSet<NSString *> *allowed = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        allowed = [NSSet setWithArray:@[
            // Updater self-update
            @"/Applications/UniXNU Updater.app",
            // Display & auto-rotation (requires CoreGraphics / WindowServer userland API)
            @"/usr/local/bin/uke-rotationsync",
            @"/Library/LaunchDaemons/com.uke.rotationsync.plist",
            // Gunyah EL2 VMM / Linux / Docker / GUI & Vulkan passthrough userland suite
            @"/usr/local/bin/uke-vmm",
            @"/usr/local/bin/uke-linux",
            @"/usr/local/bin/uke-docker",
            @"/usr/local/bin/gunyah-vfkit",
            @"/usr/local/bin/gunyah-gui",
            @"/usr/local/bin/gunyah-vkd",
            // NPU / ANE & dynamic island userland daemons/tools
            @"/private/var/ngpu/npu/bin/x1e-aned",
            @"/private/var/ngpu/npu/bin/x1e-npud",
            @"/private/var/ngpu/npu/bin/x1e-ane-stat",
            @"/private/var/ngpu/npu/bin/x1e-npu-bench",
            @"/private/var/ngpu/npu/bin/uke-bind-mount",
            @"/private/var/ngpu/npu/bin/uke-island-setup",
            @"/Library/LaunchDaemons/com.x1e.aned.plist",
            @"/Library/LaunchDaemons/org.unixnu.npu-bootstrap.plist",
            @"/Library/LaunchDaemons/org.unixnu.dynamic-island.plist",
            // SEP companion userland tools
            @"/usr/local/bin/uke-sep-tool",
            @"/usr/local/bin/uke-sep-enroll",
            @"/Library/LaunchDaemons/com.uke.sep-sync.plist",
            // TurnipDarwinWSI & Turnip Vulkan ICD (pure userland .dylib + ICD JSON)
            @"/usr/local/lib/libvulkan_uke_wsi.dylib",
            @"/usr/local/lib/libvulkan_freedreno_16k.dylib",
            @"/usr/local/share/vulkan/icd.d/uke_turnip_icd.json",
            @"/usr/local/share/vulkan/icd.d/turnip_darwin_wsi_icd.json",
            // OTA boot health marker daemon
            @"/Library/LaunchDaemons/org.unixnu.ota.markboot.plist",
        ]];
    });
    return [allowed containsObject:path];
}

static BOOL isAllowedUserlandMode(NSString *mode) {
    return [mode isEqualToString:@"0755"] || [mode isEqualToString:@"0644"];
}

static BOOL isAllowedUserlandService(NSString *svc) {
    if (svc.length == 0) return YES;
    static NSSet<NSString *> *allowedSvcs = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        allowedSvcs = [NSSet setWithArray:@[
            @"system/com.uke.rotationsync",
            @"system/com.x1e.aned",
            @"system/org.unixnu.dynamic-island",
            @"system/com.uke.sep-sync",
        ]];
    });
    return [allowedSvcs containsObject:svc];
}

static BOOL isValidSha256Hex(NSString *s) {
    if (![s isKindOfClass:[NSString class]] || s.length != 64) return NO;
    for (NSUInteger i = 0; i < 64; i++) {
        unichar c = [s characterAtIndex:i];
        BOOL ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return NO;
    }
    return YES;
}

// ── GitHub Actions workflow run helpers（CI 构件本地缺失/过期/构建失败判定）──
static BOOL workflowRunIsActive(NSDictionary *run) {
    if (![run isKindOfClass:[NSDictionary class]]) return NO;
    NSString *s = [run[@"status"] isKindOfClass:[NSString class]] ? run[@"status"] : @"";
    return [s isEqualToString:@"in_progress"] || [s isEqualToString:@"queued"] ||
           [s isEqualToString:@"waiting"] || [s isEqualToString:@"requested"] ||
           [s isEqualToString:@"pending"];
}

static BOOL workflowRunIsFailure(NSDictionary *run) {
    if (![run isKindOfClass:[NSDictionary class]]) return NO;
    NSString *c = [run[@"conclusion"] isKindOfClass:[NSString class]] ? run[@"conclusion"] : @"";
    if (c.length == 0) return NO;
    return !([c isEqualToString:@"success"] || [c isEqualToString:@"skipped"] ||
             [c isEqualToString:@"neutral"]);
}

static NSDictionary *latestSuccessfulRunInArray(NSArray *runs) {
    if (![runs isKindOfClass:[NSArray class]]) return nil;
    for (NSDictionary *r in runs) {
        if (![r isKindOfClass:[NSDictionary class]]) continue;
        if ([r[@"conclusion"] isEqualToString:@"success"]) return r;
    }
    return nil;
}

static NSString *workflowRunLabel(NSDictionary *run) {
    if (![run isKindOfClass:[NSDictionary class]]) return @"";
    NSString *num = [run[@"run_number"] description] ?: @"?";
    NSString *concl = [run[@"conclusion"] isKindOfClass:[NSString class]] ? run[@"conclusion"] : @"";
    if (concl.length == 0) {
        concl = [run[@"status"] isKindOfClass:[NSString class]] ? run[@"status"] : @"?";
    }
    NSString *title = [run[@"display_title"] isKindOfClass:[NSString class]] ? run[@"display_title"] : @"";
    if (title.length > 40) title = [[title substringToIndex:40] stringByAppendingString:@"…"];
    return [NSString stringWithFormat:@"Run #%@ %@%@%@", num, concl,
            title.length ? @" · " : @"", title];
}

static BOOL iso8601Newer(NSString *a, NSString *b) {
    if (![a isKindOfClass:[NSString class]] || a.length == 0) return NO;
    if (![b isKindOfClass:[NSString class]] || b.length == 0) return YES;
    return [a compare:b] == NSOrderedDescending;
}

static NSString *extractCodeSignCDHash40(NSString *path) {
    if (path.length == 0) return nil;
    NSTask *t = [[NSTask alloc] init];
    t.launchPath = @"/usr/bin/codesign";
    t.arguments = @[@"-dvvv", path];
    NSPipe *outP = [NSPipe pipe];
    NSPipe *errP = [NSPipe pipe];
    t.standardOutput = outP;
    t.standardError = errP;
    @try {
        [t launch];
        NSData *od = [[outP fileHandleForReading] readDataToEndOfFile];
        NSData *ed = [[errP fileHandleForReading] readDataToEndOfFile];
        [t waitUntilExit];
        if (t.terminationStatus != 0) return nil;
        NSString *txt = [NSString stringWithFormat:@"%@\n%@",
                         [[NSString alloc] initWithData:ed encoding:NSUTF8StringEncoding] ?: @"",
                         [[NSString alloc] initWithData:od encoding:NSUTF8StringEncoding] ?: @""];
        for (NSString *line in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
            if ([line hasPrefix:@"CDHash="]) {
                NSString *hex = [[[line substringFromIndex:7] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
                if (hex.length == 40) {
                    BOOL ok = YES;
                    for (NSUInteger i = 0; i < 40; i++) {
                        unichar c = [hex characterAtIndex:i];
                        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { ok = NO; break; }
                    }
                    if (ok) return hex;
                }
            }
        }
        return nil;
    } @catch (NSException *e) {
        return nil;
    }
}

static BOOL isValidCDHash40(NSString *s) {
    if (![s isKindOfClass:[NSString class]] || s.length != 40) return NO;
    NSString *low = [s lowercaseString];
    for (NSUInteger i = 0; i < 40; i++) {
        unichar c = [low characterAtIndex:i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return NO;
    }
    return YES;
}

static BOOL verifyAdHocCodeSignature(NSString *path) {
    NSTask *t = [[NSTask alloc] init];
    t.launchPath = @"/usr/bin/codesign";
    t.arguments = @[@"--verify", @"--strict", path];
    t.standardOutput = [NSPipe pipe];
    t.standardError = [NSPipe pipe];
    @try {
        [t launch];
        [t waitUntilExit];
        return (t.terminationStatus == 0);
    } @catch (NSException *e) {
        return NO;
    }
}

static OSStatus runRootBinary(AuthorizationRef auth, const char *toolPath, char *const argv[]) {
    FILE *pipe = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    OSStatus est = AuthorizationExecuteWithPrivileges(auth, toolPath, kAuthorizationFlagDefaults, (char *const *)argv, &pipe);
#pragma clang diagnostic pop
    if (pipe) {
        char buf[256];
        while (fgets(buf, sizeof(buf), pipe) != NULL) {}
        /* AuthorizationExecuteWithPrivileges returns a socketpair FILE*, NOT a popen() stream;
           pclose() always returns -1 on it, so drain to EOF (waits for child exit) and fclose(). */
        fclose(pipe);
    }
    return est;
}

- (void)recordLocalComponentVersion:(NSString *)compId
                            version:(NSString *)ver
                               auth:(AuthorizationRef)auth
                           stageDir:(NSString *)stageDir {
    if (!auth || compId.length == 0 || !isSemVerString(ver)) return;
    NSMutableDictionary *ledger = [@{ @"schema_version": @1, @"components": [NSMutableDictionary dictionary] } mutableCopy];
    NSData *oldData = [NSData dataWithContentsOfFile:kComponentVersionsPath];
    if (oldData) {
        id parsed = [NSJSONSerialization JSONObjectWithData:oldData options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            ledger = [parsed mutableCopy];
            if ([parsed[@"components"] isKindOfClass:[NSDictionary class]]) {
                ledger[@"components"] = [parsed[@"components"] mutableCopy];
            } else {
                ledger[@"components"] = [NSMutableDictionary dictionary];
            }
        }
    }
    ledger[@"components"][compId] = ver;
    NSData *outData = [NSJSONSerialization dataWithJSONObject:ledger options:(NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys) error:nil];
    if (!outData) return;
    NSString *tmpPath = [stageDir stringByAppendingPathComponent:@"component-versions.json"];
    if ([outData writeToFile:tmpPath atomically:YES]) {
        char *mkArgs[] = { "-p", "/Library/Application Support/UniXNUUpdater", NULL };
        (void)runRootBinary(auth, "/bin/mkdir", mkArgs);
        char *instArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel",
                             (char *)tmpPath.fileSystemRepresentation,
                             (char *)kComponentVersionsPath.fileSystemRepresentation, NULL };
        (void)runRootBinary(auth, "/usr/bin/install", instArgs);
    }
}

- (NSString *)resolvedCatalogSemVerForComponentId:(NSString *)compId fallback:(NSString *)fallback {
    if (isSemVerString(fallback)) return fallback;
    NSArray *comps = [self.upstreamCatalogJson isKindOfClass:[NSDictionary class]] ? self.upstreamCatalogJson[@"components"] : nil;
    if ([comps isKindOfClass:[NSArray class]]) {
        for (NSDictionary *cc in comps) {
            if ([cc isKindOfClass:[NSDictionary class]] && [[cc[@"id"] description] isEqualToString:compId]) {
                NSString *v = [cc[@"version"] isKindOfClass:[NSString class]] ? cc[@"version"] : @"";
                if (isSemVerString(v)) return v;
            }
        }
    }
    return @"0.0.1";
}

- (IBAction)installUserlandUpdates:(id)sender {
    if (self.userlandBusy || self.pendingUserlandUpdates.count == 0) return;
    if (self.pendingUserlandUpdates.count == 1 &&
        [self.pendingUserlandUpdates.firstObject[@"kind"] isEqualToString:@"setup_hint"]) {
        [self openGitHubConfig:sender];
        return;
    }
    NSMutableArray<NSDictionary *> *defaultChosen = [NSMutableArray array];
    for (NSDictionary *it in self.pendingUserlandUpdates) {
        if (![it[@"local_dev_override"] boolValue] && ![it[@"default_unchecked"] boolValue]) {
            [defaultChosen addObject:it];
        }
    }
    if (defaultChosen.count == 0) {
        [self showUserlandDetails:sender];
        return;
    }
    [self installSelectedUserlandItems:defaultChosen];
}

- (void)installSelectedUserlandItems:(NSArray<NSDictionary *> *)selectedItems {
    if (self.userlandBusy || selectedItems.count == 0) return;
    BOOL hasSetupHint = NO;
    NSMutableArray<NSDictionary *> *realItems = [NSMutableArray array];
    for (NSDictionary *it in selectedItems) {
        if ([it[@"kind"] isEqualToString:@"setup_hint"]) hasSetupHint = YES;
        else [realItems addObject:it];
    }
    if (realItems.count == 0) {
        if (hasSetupHint) [self openGitHubConfig:nil];
        return;
    }
    NSArray<NSDictionary *> *items = [realItems copy];
    BOOL isGitHubMode = [self isGitHubChannelSelected];
    BOOL needsRootAuth = NO;
    for (NSDictionary *item in items) {
        NSString *k = item[@"kind"] ?: @"file";
        if ([k isEqualToString:@"workflow_dispatch"] || [k isEqualToString:@"setup_hint"]) continue;
        if (![k isEqualToString:@"bundle_stage"]) { needsRootAuth = YES; break; }
        if (kernelSupportsOtaFlash() && kernelSupportsOtaDumpActive() &&
            self.dryRunSwitch.state == NSControlStateValueOff) {
            needsRootAuth = YES; break;
        }
    }
    self.userlandBusy = YES;
    self.userlandInstallButton.enabled = NO;
    self.userlandInstallButton.title = needsRootAuth ? @"授权中…" : @"处理中…";

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        AuthorizationRef auth = NULL;
        if (needsRootAuth) {
            OSStatus st = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &auth);
            if (st == errAuthorizationSuccess) {
                AuthorizationItem right = { kAuthorizationRightExecute, 0, NULL, 0 };
                AuthorizationRights rights = { 1, &right };
                AuthorizationFlags flags = kAuthorizationFlagDefaults | kAuthorizationFlagInteractionAllowed | kAuthorizationFlagPreAuthorize | kAuthorizationFlagExtendRights;
                st = AuthorizationCopyRights(auth, &rights, NULL, flags, NULL);
            }
            if (st != errAuthorizationSuccess || !auth) {
                if (auth) AuthorizationFree(auth, kAuthorizationFlagDefaults);
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.userlandBusy = NO;
                    self.userlandInstallButton.enabled = YES;
                    self.userlandInstallButton.title = @"立即安装";
                    self.userlandSubtitle.textColor = [NSColor secondaryLabelColor];
                    self.userlandSubtitle.stringValue = (st == errAuthorizationCanceled) ? @"已取消密码授权" : @"密码授权未通过";
                });
                return;
            }
        }

        // Private 0700 per-run staging directory (prevents /tmp symlink / TOCTOU races).
        NSString *cacheBase = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Caches/org.unixnu.ota/userland-stage"];
        NSString *stageDir = [cacheBase stringByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
        [[NSFileManager defaultManager] createDirectoryAtPath:stageDir
                                  withIntermediateDirectories:YES
                                                   attributes:@{NSFilePosixPermissions: @(0700)}
                                                        error:nil];
        NSString *errMsg = nil;
        NSUInteger installedCount = 0;
        NSUInteger stagedCount = 0;
        NSUInteger dispatchedCount = 0;
        BOOL selfUpdated = NO;
        BOOL needsTrustCacheRepack = NO;
        NSString *stagedGpuBundlePath = nil;
        NSString *stagedUefiPath = nil;
        NSString *stagedUefiSha = nil;
        NSDictionary *stagedUefiItem = nil;
        NSMutableArray<NSDictionary *> *completedItems = [NSMutableArray array];
        NSMutableOrderedSet<NSString *> *launchdLabelsToActivate = [NSMutableOrderedSet orderedSet];

        for (NSDictionary *item in items) {
            NSString *name = item[@"name"] ?: @"组件";
            NSString *urlStr = item[@"url"] ?: @"";
            NSString *dstPath = item[@"install_path"] ?: @"";
            NSString *wantSha = [item[@"sha256"] lowercaseString] ?: @"";
            NSString *mode = item[@"mode"] ?: @"0755";
            NSString *svc = item[@"restart_service"] ?: @"";
            NSString *kind = item[@"kind"] ?: @"file";
            if ([kind isEqualToString:@"repair_service"]) {
                NSString *lbl = [item[@"service_label"] isKindOfClass:[NSString class]] ? item[@"service_label"] : @"";
                if (lbl.length > 0) [launchdLabelsToActivate addObject:lbl];
                installedCount++;
                [completedItems addObject:item];
                continue;
            }
            if ([kind isEqualToString:@"workflow_dispatch"]) {
                NSString *wf = item[@"workflow"] ?: @"";
                NSString *repo = [self ghUserRepo];
                NSString *up = [self ghUpstreamRepo];
                NSString *pat = loadGitHubPAT();
                if (!repo.length || !pat.length || !wf.length) {
                    errMsg = [NSString stringWithFormat:@"触发 %@ 失败：请先配置个人 GitHub 仓库与 PAT", name];
                    break;
                }
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.userlandInstallButton.title = @"触发中…";
                    self.userlandSubtitle.textColor = [NSColor systemOrangeColor];
                    self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"正在同步上游并触发 %@ 云端构建…", name];
                });
                if (![repo.lowercaseString isEqualToString:up.lowercaseString]) {
                    dispatch_semaphore_t ssem = dispatch_semaphore_create(0);
                    NSString *syncUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/merge-upstream", repo];
                    NSMutableURLRequest *sreq = [self githubRequest:syncUrl method:@"POST" pat:pat];
                    [sreq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
                    sreq.HTTPBody = [@"{\"branch\":\"main\"}" dataUsingEncoding:NSUTF8StringEncoding];
                    [[[NSURLSession sharedSession] dataTaskWithRequest:sreq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                        (void)d; (void)r; (void)e;
                        dispatch_semaphore_signal(ssem);
                    }] resume];
                    dispatch_semaphore_wait(ssem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)));
                }
                dispatch_semaphore_t dsem = dispatch_semaphore_create(0);
                __block NSInteger dispCode = 0;
                NSString *dispUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/actions/workflows/%@/dispatches", repo, wf];
                NSMutableURLRequest *dreq = [self githubRequest:dispUrl method:@"POST" pat:pat];
                [dreq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
                NSDictionary *wfInputs = [item[@"workflow_inputs"] isKindOfClass:[NSDictionary class]] ? item[@"workflow_inputs"] : @{};
                NSDictionary *body = @{ @"ref": @"main", @"inputs": wfInputs };
                dreq.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
                [[[NSURLSession sharedSession] dataTaskWithRequest:dreq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                    (void)d; (void)e;
                    NSHTTPURLResponse *hr = (NSHTTPURLResponse *)r;
                    dispCode = hr.statusCode;
                    dispatch_semaphore_signal(dsem);
                }] resume];
                dispatch_semaphore_wait(dsem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)));
                if (dispCode == 204 || dispCode == 200) {
                    dispatchedCount++;
                    [completedItems addObject:item];
                    continue;
                }
                errMsg = (dispCode == 403)
                    ? [NSString stringWithFormat:@"触发 %@ 失败 (HTTP 403)：请给 PAT 勾选 Actions: Read and write 权限", name]
                    : [NSString stringWithFormat:@"触发 %@ 云端构建失败 (HTTP %ld)", name, (long)dispCode];
                break;
            }
            BOOL isBundleStage = [kind isEqualToString:@"bundle_stage"];
            BOOL isAppSelfUpdate = [kind isEqualToString:@"app_self_update"];
            BOOL isAppZip = [kind isEqualToString:@"app_zip"];
            BOOL isAuthStoreZip = [kind isEqualToString:@"auth_store_zip"];
            BOOL isUefiBootZip = [kind isEqualToString:@"uefi_boot_zip"];
            BOOL requiresAuth = [item[@"requires_auth"] boolValue];

            if (!isBundleStage && !isAuthStoreZip && !isUefiBootZip) {
                BOOL appZipPathOk = isAppZip &&
                    [dstPath hasPrefix:@"/Applications/"] &&
                    [dstPath hasSuffix:@".app"] &&
                    ![dstPath containsString:@".."] &&
                    [[dstPath pathComponents] count] == 3;
                if (!appZipPathOk && !isAllowedUserlandInstallPath(dstPath)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：路径不在精确白名单内 (%@)", dstPath];
                    break;
                }
                if (!isAppSelfUpdate && !isAppZip && !isAllowedUserlandMode(mode)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：非法权限位 (%@)", mode];
                    break;
                }
                if (!isAllowedUserlandService(svc)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：服务不在白名单内 (%@)", svc];
                    break;
                }
                if (!isValidSha256Hex(wantSha)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ 缺少合法 SHA-256 校验值", name];
                    break;
                }
                struct stat dstSt;
                if (lstat(dstPath.fileSystemRepresentation, &dstSt) == 0 && S_ISLNK(dstSt.st_mode)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：目标路径为符号链接 (%@)", dstPath];
                    break;
                }
            }
            if (isGitHubMode && ![urlStr hasPrefix:@"https://"]) {
                errMsg = [NSString stringWithFormat:@"安全拦截：云端模式仅允许 HTTPS 下载 (%@)", name];
                break;
            }

            dispatch_async(dispatch_get_main_queue(), ^{
                self.userlandInstallButton.title = isBundleStage ? @"校验中…" : @"安装中…";
                self.userlandSubtitle.textColor = [NSColor systemOrangeColor];
                self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"正在下载并校验 %@…", name];
            });

            NSData *blob = nil;
            if ([urlStr hasPrefix:@"https://"] || (!isGitHubMode && [urlStr hasPrefix:@"http://"])) {
                NSURLRequest *req = nil;
                NSURLSession *dlSession = [NSURLSession sharedSession];
                BOOL ownSession = NO;
                if (requiresAuth) {
                    NSString *pat = loadGitHubPAT();
                    if (pat.length == 0) {
                        errMsg = [NSString stringWithFormat:@"下载 %@ 需要配置 GitHub PAT", name];
                        break;
                    }
                    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
                    cfg.timeoutIntervalForRequest = 60.0;
                    cfg.timeoutIntervalForResource = 180.0;
                    dlSession = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:nil];
                    ownSession = YES;
                    req = [self githubRequest:urlStr method:@"GET" pat:pat];
                } else {
                    req = [NSURLRequest requestWithURL:[NSURL URLWithString:urlStr]
                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                       timeoutInterval:30.0];
                }
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                __block NSData *dl = nil;
                [[dlSession dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                    NSHTTPURLResponse *hr = (NSHTTPURLResponse *)r;
                    if (!e && d && hr.statusCode == 200) dl = d;
                    dispatch_semaphore_signal(sem);
                }] resume];
                dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
                if (ownSession) [dlSession finishTasksAndInvalidate];
                // Fallback: when raw.githubusercontent.com times out, retry via api.github.com raw contents endpoint.
                if ((!dl || dl.length == 0) && !requiresAuth &&
                    [urlStr hasPrefix:@"https://raw.githubusercontent.com/"]) {
                    NSString *rest = [urlStr substringFromIndex:[@"https://raw.githubusercontent.com/" length]];
                    NSArray<NSString *> *parts = [rest componentsSeparatedByString:@"/"];
                    if (parts.count >= 4) {
                        NSString *owner = parts[0];
                        NSString *repoName = parts[1];
                        NSString *refName = parts[2];
                        NSString *relPath = [[parts subarrayWithRange:NSMakeRange(3, parts.count - 3)] componentsJoinedByString:@"/"];
                        NSString *apiUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/%@/contents/%@?ref=%@",
                                            owner, repoName, relPath, refName];
                        NSMutableURLRequest *areq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:apiUrl]
                                                                            cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                                        timeoutInterval:30.0];
                        [areq setValue:@"application/vnd.github.raw" forHTTPHeaderField:@"Accept"];
                        [areq setValue:@"UniXNUUpdater/0.4" forHTTPHeaderField:@"User-Agent"];
                        dispatch_semaphore_t asem = dispatch_semaphore_create(0);
                        [[[NSURLSession sharedSession] dataTaskWithRequest:areq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)r;
                            if (!e && d && hr.statusCode == 200) dl = d;
                            dispatch_semaphore_signal(asem);
                        }] resume];
                        dispatch_semaphore_wait(asem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC)));
                    }
                }
                blob = dl;
            } else if (!isGitHubMode && [urlStr hasPrefix:@"file://"]) {
                blob = [NSData dataWithContentsOfURL:[NSURL URLWithString:urlStr]];
            } else {
                errMsg = [NSString stringWithFormat:@"安全拦截：不支持的来源协议 (%@)", name];
                break;
            }
            NSUInteger maxBytes = isBundleStage ? (64 * 1024 * 1024) : (32 * 1024 * 1024);
            if (!blob || blob.length == 0 || blob.length > maxBytes) {
                errMsg = [NSString stringWithFormat:@"下载 %@ 失败或体积异常", name];
                break;
            }

            if (isUefiBootZip) {
                NSFileManager *fm = [NSFileManager defaultManager];
                NSString *zipPath = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"uefi_%lu.zip", (unsigned long)(installedCount + stagedCount)]];
                NSString *unDir = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"uefi_%lu_un", (unsigned long)(installedCount + stagedCount)]];
                if (![blob writeToFile:zipPath options:NSDataWritingAtomic error:nil]) {
                    errMsg = @"暂存 UEFI 压缩包失败";
                    break;
                }
                if (!runUnzip(zipPath, unDir)) {
                    errMsg = @"解压 UEFI Artifact 失败";
                    break;
                }
                NSString *srcBoot = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    NSString *low = [n lowercaseString];
                    return ([low hasPrefix:@"boot"] && [low hasSuffix:@".img"]);
                });
                if (!srcBoot) {
                    errMsg = @"安全拦截：UEFI Artifact 中未找到 boot*.img";
                    break;
                }
                NSFileHandle *bfh = [NSFileHandle fileHandleForReadingAtPath:srcBoot];
                NSData *bhead = [bfh readDataOfLength:8];
                unsigned long long bsz = [bfh seekToEndOfFile];
                [bfh closeFile];
                if (bhead.length < 8 || memcmp(bhead.bytes, "ANDROID!", 8) != 0 ||
                    bsz < (256ULL * 1024ULL) || bsz > (64ULL * 1024ULL * 1024ULL)) {
                    errMsg = @"安全拦截：UEFI 镜像不是合法 ANDROID! boot.img";
                    break;
                }
                NSString *gotSha = [sha256OfFile(srcBoot) lowercaseString] ?: @"";
                NSString *shaFile = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [[n lowercaseString] hasSuffix:@".sha256"];
                });
                if (shaFile) {
                    NSString *shaTxt = [NSString stringWithContentsOfFile:shaFile encoding:NSUTF8StringEncoding error:nil];
                    NSString *expSha = parseFirstSha256HexFromText(shaTxt);
                    if (isValidSha256Hex(expSha) && ![gotSha isEqualToString:expSha]) {
                        errMsg = @"安全拦截：UEFI 镜像 SHA-256 校验不匹配";
                        break;
                    }
                }
                NSString *outRoot = userStageDir();
                [fm createDirectoryAtPath:outRoot
              withIntermediateDirectories:YES
                               attributes:@{NSFilePosixPermissions: @(0700)}
                                    error:nil];
                NSString *stagedBoot = [outRoot stringByAppendingPathComponent:[srcBoot lastPathComponent]];
                [fm removeItemAtPath:stagedBoot error:nil];
                if (![fm moveItemAtPath:srcBoot toPath:stagedBoot error:nil]) {
                    errMsg = @"暂存 UEFI 镜像失败";
                    break;
                }
                NSString *artId = [NSString stringWithFormat:@"%@", item[@"artifact_id"] ?: @""];
                if (artId.length > 0) {
                    [[NSUserDefaults standardUserDefaults] setObject:artId forKey:@"installedUefiArtifactId"];
                }
                [self recordLocalComponentVersion:@"uefi-unified"
                                          version:[self resolvedCatalogSemVerForComponentId:@"uefi-unified" fallback:item[@"version"]]
                                             auth:auth
                                         stageDir:stageDir];
                stagedUefiPath = stagedBoot;
                stagedUefiSha = gotSha;
                stagedUefiItem = item;
                stagedCount++;
                continue;
            }

            if (isAuthStoreZip) {
                NSFileManager *fm = [NSFileManager defaultManager];
                NSString *zipPath = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"auth_%lu.zip", (unsigned long)(installedCount + stagedCount)]];
                NSString *unDir = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"auth_%lu_un", (unsigned long)(installedCount + stagedCount)]];
                if (![blob writeToFile:zipPath options:NSDataWritingAtomic error:nil]) {
                    errMsg = @"暂存 AppleAuthStore 压缩包失败";
                    break;
                }
                if (!runUnzip(zipPath, unDir)) {
                    errMsg = @"解压 AppleAuthStore Artifact 失败";
                    break;
                }
                NSString *mfPath = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"manifest.json"];
                });
                NSData *mfData = mfPath ? [NSData dataWithContentsOfFile:mfPath] : nil;
                NSDictionary *mf = mfData ? [NSJSONSerialization JSONObjectWithData:mfData options:0 error:nil] : nil;
                if (![mf isKindOfClass:[NSDictionary class]] || ![[mf[@"component"] description] isEqualToString:@"apple-auth-store"]) {
                    errMsg = @"安全拦截：AppleAuthStore Artifact 缺少合法 manifest.json";
                    break;
                }
                NSString *srcDylib = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"libunixnu_apple_auth_store.dylib"];
                });
                NSString *srcDaemon = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"unixnu-anisetted"];
                });
                NSString *srcSapd = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"unixnu-sapd"];
                });
                NSString *srcNacd = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"unixnu-nacd"];
                });
                NSString *srcFetchFp = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"fetch-fp-engines.py"];
                });
                NSString *srcExtractFp = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"extract-fp-engines.py"];
                });
                if (!srcDylib || !srcDaemon) {
                    errMsg = @"安全拦截：AppleAuthStore Artifact 缺少 dylib 或 unixnu-anisetted";
                    break;
                }

                // Verify SHA-256, ARM64 Mach-O header, strict codesign, and 40-hex CDHash for every file
                NSArray *mfFiles = [mf[@"files"] isKindOfClass:[NSArray class]] ? mf[@"files"] : @[];
                NSMutableDictionary<NSString *, NSDictionary *> *mfByBase = [NSMutableDictionary dictionary];
                for (NSDictionary *fe in mfFiles) {
                    if ([fe isKindOfClass:[NSDictionary class]] && [fe[@"path"] isKindOfClass:[NSString class]]) {
                        mfByBase[[fe[@"path"] lastPathComponent]] = fe;
                    }
                }
                NSMutableArray<NSString *> *verifiedCdhashes = [NSMutableArray array];
                NSMutableArray<NSString *> *checkPaths = [NSMutableArray arrayWithObjects:srcDylib, srcDaemon, nil];
                if (srcSapd) [checkPaths addObject:srcSapd];
                if (srcNacd) [checkPaths addObject:srcNacd];
                BOOL verifyFailed = NO;
                for (NSString *cp in checkPaths) {
                    NSString *base = [cp lastPathComponent];
                    NSDictionary *fe = mfByBase[base];
                    NSString *expSha = [fe[@"sha256"] lowercaseString] ?: @"";
                    NSString *expCdh = [fe[@"cdhash"] lowercaseString] ?: @"";
                    if (!isValidSha256Hex(expSha) || !isValidCDHash40(expCdh)) {
                        errMsg = [NSString stringWithFormat:@"安全拦截：%@ 缺少合法 SHA-256 或 CDHash", base];
                        verifyFailed = YES; break;
                    }
                    NSString *gotSha = [sha256OfFile(cp) lowercaseString] ?: @"";
                    if (![gotSha isEqualToString:expSha]) {
                        errMsg = [NSString stringWithFormat:@"安全拦截：%@ SHA-256 校验不匹配", base];
                        verifyFailed = YES; break;
                    }
                    NSString *machoErr = nil;
                    if (!verifyArm64MachOHeader(cp, &machoErr)) {
                        errMsg = [NSString stringWithFormat:@"安全拦截：%@ 二进制格式异常（%@）", base, machoErr ?: @"非法"];
                        verifyFailed = YES; break;
                    }
                    if (!verifyAdHocCodeSignature(cp)) {
                        errMsg = [NSString stringWithFormat:@"安全拦截：%@ 缺少有效代码签名", base];
                        verifyFailed = YES; break;
                    }
                    NSString *gotCdh = extractCodeSignCDHash40(cp);
                    if (![gotCdh isEqualToString:expCdh]) {
                        errMsg = [NSString stringWithFormat:@"安全拦截：%@ CDHash 校验不匹配", base];
                        verifyFailed = YES; break;
                    }
                    [verifiedCdhashes addObject:gotCdh];
                }
                if (verifyFailed) break;

                // Anti-duplication Lock 1: stop & clean mutually exclusive legacy anisetted plist
                char *bootoutOldArgs[] = { "bootout", "system/com.uke.anisetted", NULL };
                (void)runRootBinary(auth, "/bin/launchctl", bootoutOldArgs);
                char *rmOldPlistArgs[] = { "-f", "/Library/LaunchDaemons/com.uke.anisetted.plist", NULL };
                (void)runRootBinary(auth, "/bin/rm", rmOldPlistArgs);

                // Anti-duplication Lock 2: fixed persistent Data-volume paths + single LaunchDaemon
                NSString *authDir = @"/Library/Application Support/UniXNU/AppleAuthStore";
                NSString *dstDylib = [authDir stringByAppendingPathComponent:@"libunixnu_apple_auth_store.dylib"];
                NSString *dstDaemon = @"/usr/local/bin/unixnu-anisetted";
                NSString *dstPlist = @"/Library/LaunchDaemons/org.unixnu.anisetted.plist";

                char *mkAuthDirArgs[] = { "-p", (char *)authDir.fileSystemRepresentation, "/usr/local/bin", "/Library/Application Support/UniXNUUpdater", NULL };
                if (runRootBinary(auth, "/bin/mkdir", mkAuthDirArgs) != errAuthorizationSuccess) {
                    errMsg = @"创建 AppleAuthStore 持久化目录失败";
                    break;
                }
                char *instDylibArgs[] = { "-m", "0755", "-o", "root", "-g", "wheel", (char *)srcDylib.fileSystemRepresentation, (char *)dstDylib.fileSystemRepresentation, NULL };
                if (runRootBinary(auth, "/usr/bin/install", instDylibArgs) != errAuthorizationSuccess) {
                    errMsg = @"安装 libunixnu_apple_auth_store.dylib 失败";
                    break;
                }
                char *instDaemonArgs[] = { "-m", "0755", "-o", "root", "-g", "wheel", (char *)srcDaemon.fileSystemRepresentation, (char *)dstDaemon.fileSystemRepresentation, NULL };
                if (runRootBinary(auth, "/usr/bin/install", instDaemonArgs) != errAuthorizationSuccess) {
                    errMsg = @"安装 unixnu-anisetted 失败";
                    break;
                }

                NSString *plistContent =
                    @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    @"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    @"<plist version=\"1.0\">\n"
                    @"<dict>\n"
                    @"  <key>Label</key>\n"
                    @"  <string>org.unixnu.anisetted</string>\n"
                    @"  <key>ProgramArguments</key>\n"
                    @"  <array>\n"
                    @"    <string>/usr/local/bin/unixnu-anisetted</string>\n"
                    @"  </array>\n"
                    @"  <key>RunAtLoad</key>\n"
                    @"  <true/>\n"
                    @"  <key>KeepAlive</key>\n"
                    @"  <true/>\n"
                    @"</dict>\n"
                    @"</plist>\n";
                NSString *tmpPlist = [stageDir stringByAppendingPathComponent:@"org.unixnu.anisetted.plist"];
                if (![plistContent writeToFile:tmpPlist atomically:YES encoding:NSUTF8StringEncoding error:nil]) {
                    errMsg = @"生成 org.unixnu.anisetted.plist 失败";
                    break;
                }
                char *bootoutCurArgs[] = { "bootout", "system/org.unixnu.anisetted", NULL };
                (void)runRootBinary(auth, "/bin/launchctl", bootoutCurArgs);
                char *instPlistArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel", (char *)tmpPlist.fileSystemRepresentation, (char *)dstPlist.fileSystemRepresentation, NULL };
                if (runRootBinary(auth, "/usr/bin/install", instPlistArgs) != errAuthorizationSuccess) {
                    errMsg = @"安装 org.unixnu.anisetted.plist 失败";
                    break;
                }
                char *bootstrapArgs[] = { "bootstrap", "system", (char *)dstPlist.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/launchctl", bootstrapArgs);

                // Optional on-device FairPlay Mescal daemon (unixnu-sapd on 127.0.0.1:8099) for App Store
                if (srcSapd) {
                    NSString *dstSapd = @"/usr/local/bin/unixnu-sapd";
                    NSString *dstSapdPlist = @"/Library/LaunchDaemons/org.unixnu.sapd.plist";
                    NSString *fpEnginesDir = @"/private/var/db/unixnu-auth/fp-engines";
                    char *mkFpArgs[] = { "-p", (char *)fpEnginesDir.fileSystemRepresentation, "/private/var/db/unixnu-auth/adi", NULL };
                    (void)runRootBinary(auth, "/bin/mkdir", mkFpArgs);

                    char *instSapdArgs[] = { "-m", "0755", "-o", "root", "-g", "wheel", (char *)srcSapd.fileSystemRepresentation, (char *)dstSapd.fileSystemRepresentation, NULL };
                    if (runRootBinary(auth, "/usr/bin/install", instSapdArgs) != errAuthorizationSuccess) {
                        errMsg = @"安装 unixnu-sapd 失败";
                        break;
                    }
                    if (srcFetchFp && srcExtractFp) {
                        NSString *dstFetch = [authDir stringByAppendingPathComponent:@"fetch-fp-engines.py"];
                        NSString *dstExtract = [authDir stringByAppendingPathComponent:@"extract-fp-engines.py"];
                        char *instFetchArgs[] = { "-m", "0755", "-o", "root", "-g", "wheel", (char *)srcFetchFp.fileSystemRepresentation, (char *)dstFetch.fileSystemRepresentation, NULL };
                        char *instExtArgs[] = { "-m", "0755", "-o", "root", "-g", "wheel", (char *)srcExtractFp.fileSystemRepresentation, (char *)dstExtract.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/usr/bin/install", instFetchArgs);
                        (void)runRootBinary(auth, "/usr/bin/install", instExtArgs);

                        BOOL hasFp = [fm fileExistsAtPath:[fpEnginesDir stringByAppendingPathComponent:@"libCoreFP.so"]] &&
                                     [fm fileExistsAtPath:[fpEnginesDir stringByAppendingPathComponent:@"libstoreapi.so"]];
                        if (!hasFp) {
                            dispatch_async(dispatch_get_main_queue(), ^{
                                self.progressLabel.stringValue = @"正在从苹果官方渠道拉取 FairPlay 引擎（App Store Mescal）…";
                            });
                            char *pyFetchArgs[] = { (char *)dstFetch.fileSystemRepresentation, "--output", (char *)fpEnginesDir.fileSystemRepresentation, NULL };
                            (void)runRootBinary(auth, "/usr/bin/python3", pyFetchArgs);
                        }
                    }
                    NSString *sapdPlistContent =
                        @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                        @"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                        @"<plist version=\"1.0\">\n"
                        @"<dict>\n"
                        @"  <key>Label</key>\n"
                        @"  <string>org.unixnu.sapd</string>\n"
                        @"  <key>ProgramArguments</key>\n"
                        @"  <array>\n"
                        @"    <string>/usr/local/bin/unixnu-sapd</string>\n"
                        @"    <string>--lib-dir</string>\n"
                        @"    <string>/private/var/db/unixnu-auth/fp-engines</string>\n"
                        @"    <string>--state-dir</string>\n"
                        @"    <string>/private/var/db/unixnu-auth/adi</string>\n"
                        @"    <string>--port</string>\n"
                        @"    <string>8099</string>\n"
                        @"  </array>\n"
                        @"  <key>RunAtLoad</key>\n"
                        @"  <true/>\n"
                        @"  <key>KeepAlive</key>\n"
                        @"  <true/>\n"
                        @"  <key>ThrottleInterval</key>\n"
                        @"  <integer>5</integer>\n"
                        @"</dict>\n"
                        @"</plist>\n";
                    NSString *tmpSapdPlist = [stageDir stringByAppendingPathComponent:@"org.unixnu.sapd.plist"];
                    if ([sapdPlistContent writeToFile:tmpSapdPlist atomically:YES encoding:NSUTF8StringEncoding error:nil]) {
                        char *bootoutSapdArgs[] = { "bootout", "system/org.unixnu.sapd", NULL };
                        (void)runRootBinary(auth, "/bin/launchctl", bootoutSapdArgs);
                        char *instSapdPlistArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel", (char *)tmpSapdPlist.fileSystemRepresentation, (char *)dstSapdPlist.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/usr/bin/install", instSapdPlistArgs);
                        char *bootSapdArgs[] = { "bootstrap", "system", (char *)dstSapdPlist.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/bin/launchctl", bootSapdArgs);
                    }
                }

                // Optional zero-VM NAC & APNs signer daemon (unixnu-nacd on 127.0.0.1:19836, PR #12 4th component)
                if (srcNacd) {
                    NSString *dstNacd = @"/usr/local/bin/unixnu-nacd";
                    NSString *dstNacdPlist = @"/Library/LaunchDaemons/org.unixnu.nacd.plist";
                    NSString *nacStateDir = @"/private/var/db/unixnu-auth/nac";
                    char *mkNacArgs[] = { "-p", (char *)nacStateDir.fileSystemRepresentation, NULL };
                    (void)runRootBinary(auth, "/bin/mkdir", mkNacArgs);

                    char *instNacdArgs[] = { "-m", "0755", "-o", "root", "-g", "wheel", (char *)srcNacd.fileSystemRepresentation, (char *)dstNacd.fileSystemRepresentation, NULL };
                    if (runRootBinary(auth, "/usr/bin/install", instNacdArgs) != errAuthorizationSuccess) {
                        errMsg = @"安装 unixnu-nacd 失败";
                        break;
                    }
                    NSString *nacdPlistContent =
                        @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                        @"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                        @"<plist version=\"1.0\">\n"
                        @"<dict>\n"
                        @"  <key>Label</key>\n"
                        @"  <string>org.unixnu.nacd</string>\n"
                        @"  <key>ProcessType</key>\n"
                        @"  <string>Standard</string>\n"
                        @"  <key>ProgramArguments</key>\n"
                        @"  <array>\n"
                        @"    <string>/usr/local/bin/unixnu-nacd</string>\n"
                        @"    <string>--state-dir</string>\n"
                        @"    <string>/private/var/db/unixnu-auth/nac</string>\n"
                        @"    <string>--port</string>\n"
                        @"    <string>19836</string>\n"
                        @"  </array>\n"
                        @"  <key>RunAtLoad</key>\n"
                        @"  <true/>\n"
                        @"  <key>KeepAlive</key>\n"
                        @"  <true/>\n"
                        @"  <key>ThrottleInterval</key>\n"
                        @"  <integer>5</integer>\n"
                        @"</dict>\n"
                        @"</plist>\n";
                    NSString *tmpNacdPlist = [stageDir stringByAppendingPathComponent:@"org.unixnu.nacd.plist"];
                    if ([nacdPlistContent writeToFile:tmpNacdPlist atomically:YES encoding:NSUTF8StringEncoding error:nil]) {
                        char *bootoutNacdArgs[] = { "bootout", "system/org.unixnu.nacd", NULL };
                        (void)runRootBinary(auth, "/bin/launchctl", bootoutNacdArgs);
                        char *instNacdPlistArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel", (char *)tmpNacdPlist.fileSystemRepresentation, (char *)dstNacdPlist.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/usr/bin/install", instNacdPlistArgs);
                        char *bootNacdArgs[] = { "bootstrap", "system", (char *)dstNacdPlist.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/bin/launchctl", bootNacdArgs);
                    }
                }

                // Seed macOS 27.3 defaults (only if absent, preserving user overrides):
                // - auth_native_mode.txt = fast (native App Store /auth/v1/native/fast)
                // - cdpd_guard.txt = 0 (allow native macOS CDP/Octagon enrollment for iCloud Passwords & Keychain)
                NSString *authDbDir = @"/private/var/db/unixnu-auth";
                char *mkAuthDbArgs[] = { "-p", (char *)authDbDir.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/mkdir", mkAuthDbArgs);
                NSString *nativeModePath = [authDbDir stringByAppendingPathComponent:@"auth_native_mode.txt"];
                if (![fm fileExistsAtPath:nativeModePath]) {
                    NSString *tmpNativeMode = [stageDir stringByAppendingPathComponent:@"auth_native_mode.txt"];
                    if ([@"fast\n" writeToFile:tmpNativeMode atomically:YES encoding:NSUTF8StringEncoding error:nil]) {
                        char *instModeArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel", (char *)tmpNativeMode.fileSystemRepresentation, (char *)nativeModePath.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/usr/bin/install", instModeArgs);
                    }
                }
                NSString *cdpdGuardPath = [authDbDir stringByAppendingPathComponent:@"cdpd_guard.txt"];
                if (![fm fileExistsAtPath:cdpdGuardPath]) {
                    NSString *tmpCdpdGuard = [stageDir stringByAppendingPathComponent:@"cdpd_guard.txt"];
                    if ([@"0\n" writeToFile:tmpCdpdGuard atomically:YES encoding:NSUTF8StringEncoding error:nil]) {
                        char *instGuardArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel", (char *)tmpCdpdGuard.fileSystemRepresentation, (char *)cdpdGuardPath.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/usr/bin/install", instGuardArgs);
                    }
                }
                // Ensure /System/Volumes/Data/Library/Apple is a real writable directory
                // (not a symlink to read-only /System/Library/Templates/Data/Library/Apple)
                // so system_installd can create InstallerSandboxes for Apple pkgs (e.g. Xcode components).
                NSString *dataLibApple = @"/System/Volumes/Data/Library/Apple";
                NSString *tmplLibApple = @"/System/Library/Templates/Data/Library/Apple";
                NSDictionary *laAttrs = [fm attributesOfItemAtPath:dataLibApple error:nil];
                if ([[laAttrs fileType] isEqualToString:NSFileTypeSymbolicLink] &&
                    [fm fileExistsAtPath:tmplLibApple]) {
                    NSString *realTmp = @"/System/Volumes/Data/Library/Apple.unixnu_tmp";
                    char *rmTmpArgs[] = { "-rf", (char *)realTmp.fileSystemRepresentation, NULL };
                    (void)runRootBinary(auth, "/bin/rm", rmTmpArgs);
                    char *cpArgs[] = { "-a", (char *)tmplLibApple.fileSystemRepresentation, (char *)realTmp.fileSystemRepresentation, NULL };
                    if (runRootBinary(auth, "/bin/cp", cpArgs) == errAuthorizationSuccess) {
                        NSString *sandboxDir = [realTmp stringByAppendingPathComponent:@"System/Library/InstallerSandboxes"];
                        char *mkSbArgs[] = { "-d", "-m", "0755", "-o", "root", "-g", "wheel", (char *)sandboxDir.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/usr/bin/install", mkSbArgs);
                        char *rmLinkArgs[] = { "-f", (char *)dataLibApple.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/bin/rm", rmLinkArgs);
                        char *mvArgs[] = { (char *)realTmp.fileSystemRepresentation, (char *)dataLibApple.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/bin/mv", mvArgs);
                    } else {
                        (void)runRootBinary(auth, "/bin/rm", rmTmpArgs);
                    }
                }

                // Anti-duplication Lock 3 & Anti-drop: update persistent trust-registry.json by component key
                NSMutableDictionary *reg = [@{ @"version": @1, @"components": [NSMutableDictionary dictionary] } mutableCopy];
                NSData *oldRegData = [NSData dataWithContentsOfFile:kTrustRegistryPath];
                if (oldRegData) {
                    NSDictionary *parsed = [NSJSONSerialization JSONObjectWithData:oldRegData options:0 error:nil];
                    if ([parsed isKindOfClass:[NSDictionary class]] && [parsed[@"components"] isKindOfClass:[NSDictionary class]]) {
                        reg = [parsed mutableCopy];
                        reg[@"components"] = [parsed[@"components"] mutableCopy];
                    }
                }
                reg[@"components"][@"apple-auth-store"] = verifiedCdhashes;
                NSData *newRegData = [NSJSONSerialization dataWithJSONObject:reg options:(NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys) error:nil];
                NSString *tmpReg = [stageDir stringByAppendingPathComponent:@"trust-registry.json"];
                if (newRegData && [newRegData writeToFile:tmpReg atomically:YES]) {
                    char *instRegArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel", (char *)tmpReg.fileSystemRepresentation, (char *)kTrustRegistryPath.fileSystemRepresentation, NULL };
                    (void)runRootBinary(auth, "/usr/bin/install", instRegArgs);
                }

                NSString *artId = [NSString stringWithFormat:@"%@", item[@"artifact_id"] ?: @""];
                if (artId.length > 0) {
                    [[NSUserDefaults standardUserDefaults] setObject:artId forKey:@"installedAuthStoreArtifactId"];
                }
                [self recordLocalComponentVersion:@"apple-auth-store"
                                          version:[self resolvedCatalogSemVerForComponentId:@"apple-auth-store" fallback:item[@"version"]]
                                             auth:auth
                                         stageDir:stageDir];
                NSString *installedDylibSha = [sha256OfFile(@"/Library/Application Support/UniXNU/AppleAuthStore/libunixnu_apple_auth_store.dylib") lowercaseString];
                if (installedDylibSha.length == 64) {
                    [[NSUserDefaults standardUserDefaults] setObject:installedDylibSha forKey:@"installedAuthStoreDylibSha256"];
                }
                needsTrustCacheRepack = YES;
                installedCount++;
                [completedItems addObject:item];
                continue;
            }

            if (isBundleStage) {
                NSFileManager *fm = [NSFileManager defaultManager];
                NSString *zipPath = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"ul_%lu.zip", (unsigned long)(installedCount + stagedCount)]];
                NSString *unDir = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"ul_%lu_un", (unsigned long)(installedCount + stagedCount)]];
                if (![blob writeToFile:zipPath options:NSDataWritingAtomic error:nil]) {
                    errMsg = [NSString stringWithFormat:@"暂存 %@ 压缩包失败", name];
                    break;
                }
                if (!runUnzip(zipPath, unDir)) {
                    errMsg = [NSString stringWithFormat:@"解压 %@ Artifact 失败", name];
                    break;
                }
                NSString *bundleName = item[@"bundle_name"] ?: @"NativeAdrenoMetalV2.bundle";
                if (![bundleName isEqualToString:@"NativeAdrenoMetalV2.bundle"]) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：未授权的组件包 (%@)", bundleName];
                    break;
                }
                NSString *srcBundle = findDirectoryRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:bundleName];
                });
                if (!srcBundle) {
                    errMsg = [NSString stringWithFormat:@"Artifact 中未找到 %@", bundleName];
                    break;
                }
                NSString *execRel = item[@"executable_relpath"] ?: @"Contents/MacOS/NativeAdrenoMetalV2";
                if (!isAllowedBundleStageExecRel(execRel)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：未授权的组件可执行路径 (%@)", execRel];
                    break;
                }
                NSString *srcExec = [srcBundle stringByAppendingPathComponent:execRel];
                if (![fm fileExistsAtPath:srcExec]) {
                    errMsg = [NSString stringWithFormat:@"%@ 缺少可执行文件", bundleName];
                    break;
                }
                NSString *shaFile = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n hasSuffix:@".sha256"];
                });
                NSString *bundleSha = wantSha;
                if (!isValidSha256Hex(bundleSha) && shaFile) {
                    NSString *shaTxt = [NSString stringWithContentsOfFile:shaFile encoding:NSUTF8StringEncoding error:nil];
                    bundleSha = parseFirstSha256HexFromText(shaTxt) ?: @"";
                }
                if (!isValidSha256Hex(bundleSha)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ 缺少合法 .sha256 校验文件", name];
                    break;
                }
                NSString *gotExecSha = [sha256OfFile(srcExec) lowercaseString] ?: @"";
                if (![gotExecSha isEqualToString:bundleSha]) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ SHA-256 校验不匹配", name];
                    break;
                }
                if (!verifyAdHocCodeSignature(srcBundle)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ 缺少有效代码签名", name];
                    break;
                }
                NSString *machoErr = nil;
                if (!verifyArm64MachOHeader(srcExec, &machoErr)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ 二进制校验失败（%@）", name, machoErr ?: @"格式异常"];
                    break;
                }

                // Stage into user-private 0700 directory; do NOT overwrite /Library/GPUBundles
                // because 16K images load /System/Library/Extensions/NativeAdrenoMetalV2.bundle
                // with matching trustcache CDHash.
                NSString *outRoot = userStageDir();
                [fm createDirectoryAtPath:outRoot
              withIntermediateDirectories:YES
                               attributes:@{NSFilePosixPermissions: @(0700)}
                                    error:nil];
                NSString *stagedBundle = [outRoot stringByAppendingPathComponent:bundleName];
                [fm removeItemAtPath:stagedBundle error:nil];
                if (![fm moveItemAtPath:srcBundle toPath:stagedBundle error:nil]) {
                    errMsg = [NSString stringWithFormat:@"暂存 %@ 失败", bundleName];
                    break;
                }
                if (shaFile) {
                    NSString *stagedSha = [outRoot stringByAppendingPathComponent:[shaFile lastPathComponent]];
                    [fm removeItemAtPath:stagedSha error:nil];
                    [fm copyItemAtPath:shaFile toPath:stagedSha error:nil];
                }
                NSString *artId = [NSString stringWithFormat:@"%@", item[@"artifact_id"] ?: @""];
                if (artId.length > 0) {
                    [[NSUserDefaults standardUserDefaults] setObject:artId forKey:@"stagedMetalV2ArtifactId"];
                }
                [self recordLocalComponentVersion:@"nativemetal-v2"
                                          version:[self resolvedCatalogSemVerForComponentId:@"nativemetal-v2" fallback:item[@"version"]]
                                             auth:auth
                                         stageDir:stageDir];
                stagedGpuBundlePath = stagedBundle;
                needsTrustCacheRepack = YES;
                stagedCount++;
                [completedItems addObject:item];
                continue;
            }

            if (isAppZip) {
                NSString *appFileName = [dstPath lastPathComponent];
                NSString *zipPath = [stageDir stringByAppendingPathComponent:@"companion_app.zip"];
                NSString *unDir = [stageDir stringByAppendingPathComponent:@"companion_app_un"];
                if (![blob writeToFile:zipPath options:NSDataWritingAtomic error:nil]) {
                    errMsg = [NSString stringWithFormat:@"暂存 %@ 压缩包失败", name];
                    break;
                }
                NSString *gotZipSha = [sha256OfFile(zipPath) lowercaseString] ?: @"";
                if (![gotZipSha isEqualToString:wantSha]) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ SHA-256 校验不匹配", name];
                    break;
                }
                uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
                if (loadTrustedEd25519PubKey32(edPub, NULL)) {
                    NSString *itemSig = [item[@"ed25519_sig"] isKindOfClass:[NSString class]] ? item[@"ed25519_sig"] : @"";
                    if (!verifyEd25519FileSignature(gotZipSha, itemSig, edPub)) {
                        errMsg = [NSString stringWithFormat:@"安全拦截：%@ Ed25519 签名缺失或验证失败", name];
                        break;
                    }
                }
                if (!runUnzip(zipPath, unDir)) {
                    errMsg = [NSString stringWithFormat:@"解压 %@ 压缩包失败", name];
                    break;
                }
                NSString *srcApp = findDirectoryRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:appFileName] || [n hasSuffix:@".app"];
                });
                if (!srcApp) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：压缩包中未找到 %@", appFileName];
                    break;
                }
                if (!verifyAdHocCodeSignature(srcApp)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ 缺少有效代码签名", name];
                    break;
                }
                NSString *tmpNew = [@"/Applications" stringByAppendingPathComponent:[NSString stringWithFormat:@".%@.new", appFileName]];
                char *rmNewArgs[] = { "-rf", (char *)tmpNew.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/rm", rmNewArgs);
                char *dittoArgs[] = { (char *)srcApp.fileSystemRepresentation, (char *)tmpNew.fileSystemRepresentation, NULL };
                if (runRootBinary(auth, "/usr/bin/ditto", dittoArgs) != errAuthorizationSuccess) {
                    errMsg = [NSString stringWithFormat:@"拷贝 %@ 失败", name];
                    break;
                }
                char *rmOldArgs[] = { "-rf", (char *)dstPath.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/rm", rmOldArgs);
                char *mvNewArgs[] = { (char *)tmpNew.fileSystemRepresentation, (char *)dstPath.fileSystemRepresentation, NULL };
                if (runRootBinary(auth, "/bin/mv", mvNewArgs) != errAuthorizationSuccess) {
                    errMsg = [NSString stringWithFormat:@"部署 %@ 失败", name];
                    break;
                }
                char *chmodAppArgs[] = { "-R", "a+rX", (char *)dstPath.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/chmod", chmodAppArgs);
                NSString *appCompId = [item[@"id"] isKindOfClass:[NSString class]] ? item[@"id"] : @"";
                NSString *appVer = [item[@"version"] isKindOfClass:[NSString class]] ? item[@"version"] : @"";
                if (appCompId.length > 0 && isSemVerString(appVer)) {
                    [self recordLocalComponentVersion:appCompId version:appVer auth:auth stageDir:stageDir];
                }
                installedCount++;
                [completedItems addObject:item];
                continue;
            }

            if (isAppSelfUpdate) {
                if (![dstPath isEqualToString:@"/Applications/UniXNU Updater.app"]) {
                    errMsg = @"安全拦截：自更新目标路径非法";
                    break;
                }
                NSString *zipPath = [stageDir stringByAppendingPathComponent:@"updater_self.zip"];
                NSString *unDir = [stageDir stringByAppendingPathComponent:@"updater_self_un"];
                if (![blob writeToFile:zipPath options:NSDataWritingAtomic error:nil]) {
                    errMsg = @"暂存更新器压缩包失败";
                    break;
                }
                NSString *gotZipSha = [sha256OfFile(zipPath) lowercaseString] ?: @"";
                if (![gotZipSha isEqualToString:wantSha]) {
                    errMsg = @"安全拦截：UniXNU Updater 压缩包 SHA-256 校验不匹配";
                    break;
                }
                uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
                if (loadTrustedEd25519PubKey32(edPub, NULL)) {
                    NSString *itemSig = [item[@"ed25519_sig"] isKindOfClass:[NSString class]] ? item[@"ed25519_sig"] : @"";
                    if (!verifyEd25519FileSignature(gotZipSha, itemSig, edPub)) {
                        errMsg = @"安全拦截：UniXNU Updater 压缩包 Ed25519 签名缺失或验证失败";
                        break;
                    }
                }
                if (!runUnzip(zipPath, unDir)) {
                    errMsg = @"解压 UniXNU Updater 压缩包失败";
                    break;
                }
                NSString *srcApp = findDirectoryRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"UniXNU Updater.app"];
                });
                if (!srcApp) {
                    errMsg = @"安全拦截：压缩包中未找到 UniXNU Updater.app";
                    break;
                }
                NSString *srcBin = [srcApp stringByAppendingPathComponent:@"Contents/MacOS/UniXNUUpdater"];
                NSString *machoErr = nil;
                if (!verifyArm64MachOHeader(srcBin, &machoErr)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：新版更新器二进制校验失败（%@）", machoErr ?: @"格式异常"];
                    break;
                }
                if (!verifyAdHocCodeSignature(srcApp)) {
                    errMsg = @"安全拦截：新版 UniXNU Updater.app 缺少有效代码签名";
                    break;
                }

                NSString *tmpNew = @"/Applications/.UniXNU Updater.app.new";
                NSString *tmpOld = @"/Applications/.UniXNU Updater.app.old";
                char *rmNewArgs[] = { "-rf", (char *)tmpNew.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/rm", rmNewArgs);
                char *dittoArgs[] = { (char *)srcApp.fileSystemRepresentation, (char *)tmpNew.fileSystemRepresentation, NULL };
                if (runRootBinary(auth, "/usr/bin/ditto", dittoArgs) != errAuthorizationSuccess) {
                    errMsg = @"拷贝新版 UniXNU Updater.app 失败";
                    break;
                }
                char *rmOldArgs[] = { "-rf", (char *)tmpOld.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/rm", rmOldArgs);
                BOOL hadOld = [[NSFileManager defaultManager] fileExistsAtPath:dstPath];
                if (hadOld) {
                    char *mvOldArgs[] = { (char *)dstPath.fileSystemRepresentation, (char *)tmpOld.fileSystemRepresentation, NULL };
                    if (runRootBinary(auth, "/bin/mv", mvOldArgs) != errAuthorizationSuccess) {
                        (void)runRootBinary(auth, "/bin/rm", rmNewArgs);
                        errMsg = @"备份旧版 UniXNU Updater.app 失败";
                        break;
                    }
                }
                char *mvNewArgs[] = { (char *)tmpNew.fileSystemRepresentation, (char *)dstPath.fileSystemRepresentation, NULL };
                if (runRootBinary(auth, "/bin/mv", mvNewArgs) != errAuthorizationSuccess) {
                    if (hadOld) {
                        char *restoreArgs[] = { (char *)tmpOld.fileSystemRepresentation, (char *)dstPath.fileSystemRepresentation, NULL };
                        (void)runRootBinary(auth, "/bin/mv", restoreArgs);
                    }
                    errMsg = @"替换 UniXNU Updater.app 失败（已回滚旧版）";
                    break;
                }
                if (hadOld) {
                    (void)runRootBinary(auth, "/bin/rm", rmOldArgs);
                }
                selfUpdated = YES;
                installedCount++;
                [completedItems addObject:item];
                continue;
            }

            NSString *tmpPath = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"ul_%lu.bin", (unsigned long)installedCount]];
            if (![blob writeToFile:tmpPath options:NSDataWritingAtomic error:nil]) {
                errMsg = [NSString stringWithFormat:@"暂存 %@ 失败", name];
                break;
            }
            NSString *gotSha = [sha256OfFile(tmpPath) lowercaseString] ?: @"";
            if (![gotSha isEqualToString:wantSha]) {
                errMsg = [NSString stringWithFormat:@"安全拦截：%@ SHA-256 校验不匹配", name];
                break;
            }
            {
                uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
                NSString *itemSig = [item[@"ed25519_sig"] isKindOfClass:[NSString class]] ? item[@"ed25519_sig"] : @"";
                if (loadTrustedEd25519PubKey32(edPub, NULL)) {
                    if (itemSig.length > 0 && !verifyEd25519FileSignature(gotSha, itemSig, edPub)) {
                        errMsg = [NSString stringWithFormat:@"安全拦截：%@ Ed25519 签名验证失败", name];
                        break;
                    }
                }
            }
            BOOL isDylib = [[dstPath lowercaseString] hasSuffix:@".dylib"];
            if (isDylib || ([mode isEqualToString:@"0755"] && !fileStartsWithShebang(tmpPath))) {
                NSString *machoErr = nil;
                if (!verifyArm64MachOHeader(tmpPath, &machoErr)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ 二进制格式校验失败（%@）", name, machoErr ?: @"格式异常"];
                    break;
                }
                if (!verifyAdHocCodeSignature(tmpPath)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：%@ 缺少有效代码签名", name];
                    break;
                }
            }

            // Ensure parent directory exists with explicit 0755 root:wheel ownership (fixes first-time install under /private/var/ngpu/...).
            NSString *dstDir = [dstPath stringByDeletingLastPathComponent];
            char *mkdirArgs[] = { "-d", "-m", "0755", "-o", "root", "-g", "wheel", (char *)dstDir.fileSystemRepresentation, NULL };
            (void)runRootBinary(auth, "/usr/bin/install", mkdirArgs);

            // Direct argv[] execution (NO /bin/sh -c, zero shell injection surface!).
            char *instArgs[] = {
                "-m", (char *)mode.UTF8String,
                "-o", "root",
                "-g", "wheel",
                (char *)tmpPath.fileSystemRepresentation,
                (char *)dstPath.fileSystemRepresentation,
                NULL
            };
            OSStatus est = runRootBinary(auth, "/usr/bin/install", instArgs);
            if (est != errAuthorizationSuccess) {
                errMsg = [NSString stringWithFormat:@"安装 %@ 失败 (err=%d)", name, (int)est];
                break;
            }
            // Register uke-bind-mount CDHash in trust-registry.json so future vendor_boot repacks preserve Dynamic Island bindfs trust.
            if ([dstPath isEqualToString:@"/private/var/ngpu/npu/bin/uke-bind-mount"]) {
                NSString *bmCdh = extractCodeSignCDHash40(tmpPath);
                if (isValidCDHash40(bmCdh)) {
                    NSMutableDictionary *reg = [@{ @"version": @1, @"components": [NSMutableDictionary dictionary] } mutableCopy];
                    NSData *oldRegData = [NSData dataWithContentsOfFile:kTrustRegistryPath];
                    if (oldRegData) {
                        NSDictionary *parsed = [NSJSONSerialization JSONObjectWithData:oldRegData options:0 error:nil];
                        if ([parsed isKindOfClass:[NSDictionary class]] && [parsed[@"components"] isKindOfClass:[NSDictionary class]]) {
                            reg = [parsed mutableCopy];
                            reg[@"components"] = [parsed[@"components"] mutableCopy];
                        }
                    }
                    reg[@"components"][@"dynamic-island"] = @[bmCdh];
                    NSData *newRegData = [NSJSONSerialization dataWithJSONObject:reg options:(NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys) error:nil];
                    NSString *tmpReg = [stageDir stringByAppendingPathComponent:@"trust-registry-di.json"];
                    if (newRegData && [newRegData writeToFile:tmpReg atomically:YES]) {
                        char *mkRegDir[] = { "-d", "-m", "0755", "-o", "root", "-g", "wheel", "/Library/Application Support/UniXNUUpdater", NULL };
                        (void)runRootBinary(auth, "/usr/bin/install", mkRegDir);
                        char *instRegArgs[] = { "-m", "0644", "-o", "root", "-g", "wheel", (char *)tmpReg.fileSystemRepresentation, (char *)kTrustRegistryPath.fileSystemRepresentation, NULL };
                        if (runRootBinary(auth, "/usr/bin/install", instRegArgs) == errAuthorizationSuccess) {
                            needsTrustCacheRepack = YES;
                        }
                    }
                }
            }
            // Collect LaunchDaemon labels so first-time installs get bootout + bootstrap + kickstart AFTER all files (bin + plist) are installed.
            if ([[dstPath stringByDeletingLastPathComponent] isEqualToString:@"/Library/LaunchDaemons"] && [dstPath hasSuffix:@".plist"]) {
                NSString *lbl = [[dstPath lastPathComponent] stringByDeletingPathExtension];
                if (lbl.length > 0) [launchdLabelsToActivate addObject:lbl];
            }
            if ([svc hasPrefix:@"system/"]) {
                NSString *lbl = [svc substringFromIndex:7];
                if (lbl.length > 0) [launchdLabelsToActivate addObject:lbl];
            } else if (svc.length > 0) {
                char *kcArgs[] = { "kickstart", "-k", (char *)svc.UTF8String, NULL };
                (void)runRootBinary(auth, "/bin/launchctl", kcArgs);
            }
            NSString *itemId = [item[@"id"] isKindOfClass:[NSString class]] ? item[@"id"] : @"";
            NSString *itemVer = [item[@"version"] isKindOfClass:[NSString class]] ? item[@"version"] : @"";
            if (itemId.length > 0 && isSemVerString(itemVer)) {
                [self recordLocalComponentVersion:itemId version:itemVer auth:auth stageDir:stageDir];
            }
            installedCount++;
            [completedItems addObject:item];
        }

        // Activate all touched LaunchDaemons after every selected binary & plist is in place
        // (fixes first-time install where `launchctl kickstart` alone fails on unbootstrapped plists).
        if (!errMsg && auth && launchdLabelsToActivate.count > 0) {
            NSFileManager *lfm = [NSFileManager defaultManager];
            for (NSString *lbl in launchdLabelsToActivate) {
                NSString *plistPath = [NSString stringWithFormat:@"/Library/LaunchDaemons/%@.plist", lbl];
                if (![lfm fileExistsAtPath:plistPath]) continue;
                NSString *sysTarget = [NSString stringWithFormat:@"system/%@", lbl];
                char *boArgs[] = { "bootout", (char *)sysTarget.UTF8String, NULL };
                (void)runRootBinary(auth, "/bin/launchctl", boArgs);
                char *bsArgs[] = { "bootstrap", "system", (char *)plistPath.fileSystemRepresentation, NULL };
                (void)runRootBinary(auth, "/bin/launchctl", bsArgs);
                char *kcArgs[] = { "kickstart", "-k", (char *)sysTarget.UTF8String, NULL };
                (void)runRootBinary(auth, "/bin/launchctl", kcArgs);
            }
            NSSet<NSString *> *activatedSet = [NSSet setWithArray:launchdLabelsToActivate.array];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self.unloadedDaemonLabels.count > 0) {
                    NSMutableSet<NSString *> *m = [self.unloadedDaemonLabels mutableCopy];
                    [m minusSet:activatedSet];
                    self.unloadedDaemonLabels = [m copy];
                }
            });
        }

        // Unified post-batch handoff after ALL selected files/daemons are installed & bootstrapped:
        // 1. If continuing into a kernel-coupled update, defer vendor_boot repack to the kernel flash
        //    (so new kernel + staged GPU + updated trust-registry.json are packed in ONE slot switch).
        // 2. Otherwise, if vendor_boot repack is needed (AuthStore / GPU / Dynamic Island), run it once
        //    and keep any co-selected UEFI item pending for post-reboot (prevents boot/vendor_boot collision).
        // 3. Otherwise, if only UEFI was selected, flash boot partition to the inactive slot.
        if (!errMsg && !selfUpdated && self.continueKernelUpdateAfterUserland) {
            if (stagedUefiItem) [completedItems addObject:stagedUefiItem];
            if (stagedGpuBundlePath.length > 0) {
                NSString *gpuCarry = [stagedGpuBundlePath copy];
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.pendingCoupledGpuBundlePath = gpuCarry;
                });
            }
        } else if (!errMsg && !selfUpdated && (needsTrustCacheRepack || stagedGpuBundlePath.length > 0) && auth &&
                   kernelSupportsOtaFlash() && kernelSupportsOtaDumpActive() &&
                   self.dryRunSwitch.state == NSControlStateValueOff) {
            AuthorizationRef handoffAuth = auth;
            auth = NULL;
            NSString *gpuCarry = [stagedGpuBundlePath copy];
            BOOL deferredUefi = (stagedUefiItem != nil);
            [[NSFileManager defaultManager] removeItemAtPath:stageDir error:nil];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.userlandBusy = NO;
                NSMutableArray<NSDictionary *> *remaining = [NSMutableArray array];
                for (NSDictionary *pItem in self.pendingUserlandUpdates) {
                    if (![completedItems containsObject:pItem]) [remaining addObject:pItem];
                }
                self.pendingUserlandUpdates = remaining.count ? remaining : nil;
                if (remaining.count > 0) {
                    [self refreshUserlandCardUI];
                    if (deferredUefi) {
                        self.userlandSubtitle.textColor = [NSColor systemOrangeColor];
                        self.userlandSubtitle.stringValue = @"已优先重封 vendor_boot；重启后再点安装即可写入 UEFI";
                    }
                } else {
                    [self setUserlandCardVisible:NO];
                }
                [self releaseAuthRef];
                self.authRef = handoffAuth;
                [self repackActiveVendorBootWithKernelPath:nil gpuBundlePath:gpuCarry];
            });
            return;
        } else if (!errMsg && !selfUpdated && stagedUefiPath.length > 0 && auth &&
                   kernelSupportsOtaFlash() && self.dryRunSwitch.state == NSControlStateValueOff) {
            if (stagedUefiItem) [completedItems addObject:stagedUefiItem];
            AuthorizationRef handoffAuth = auth;
            auth = NULL;
            NSString *uefiPathCarry = [stagedUefiPath copy];
            NSString *uefiShaCarry = [stagedUefiSha copy];
            NSDictionary *uefiItemCarry = stagedUefiItem;
            [[NSFileManager defaultManager] removeItemAtPath:stageDir error:nil];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.userlandBusy = NO;
                NSMutableArray<NSDictionary *> *remaining = [NSMutableArray array];
                for (NSDictionary *pItem in self.pendingUserlandUpdates) {
                    if (![completedItems containsObject:pItem]) [remaining addObject:pItem];
                }
                self.pendingUserlandUpdates = remaining.count ? remaining : nil;
                if (remaining.count > 0) [self refreshUserlandCardUI];
                else [self setUserlandCardVisible:NO];
                [self releaseAuthRef];
                self.authRef = handoffAuth;
                NSMutableDictionary *bootMf = [self.manifest mutableCopy] ?: [NSMutableDictionary dictionary];
                bootMf[@"partition"] = @"boot";
                bootMf[@"version"] = uefiItemCarry[@"version"] ?: @"UEFI";
                bootMf[@"notes"] = uefiItemCarry[@"notes"] ?: @"UEFI 统一 16K 固件成对安全更新";
                self.manifest = bootMf;
                [self flashInactiveSlotWithPath:uefiPathCarry sha256:uefiShaCarry];
            });
            return;
        } else if (stagedUefiItem) {
            [completedItems addObject:stagedUefiItem];
        }

        if (auth) AuthorizationFree(auth, kAuthorizationFlagDefaults);
        [[NSFileManager defaultManager] removeItemAtPath:stageDir error:nil];

        dispatch_async(dispatch_get_main_queue(), ^{
            self.userlandBusy = NO;
            NSMutableArray<NSDictionary *> *remaining = [NSMutableArray array];
            for (NSDictionary *pItem in self.pendingUserlandUpdates) {
                if (![completedItems containsObject:pItem]) {
                    [remaining addObject:pItem];
                }
            }
            if (selfUpdated) self.updaterSelfUpdateItem = nil;
            for (NSDictionary *doneItem in completedItems) {
                if ([doneItem[@"id"] isEqualToString:@"unixnu-doctor"]) {
                    self.doctorUpdateItem = nil;
                    self.doctorProbeStatus = @"installed";
                }
            }
            if (errMsg) {
                self.continueKernelUpdateAfterUserland = NO;
                self.pendingUserlandUpdates = remaining;
                if (remaining.count > 0) [self refreshUserlandCardUI];
                self.userlandInstallButton.enabled = (remaining.count > 0);
                self.userlandInstallButton.title = @"重试";
                self.userlandSubtitle.textColor = [NSColor systemRedColor];
                self.userlandSubtitle.stringValue = errMsg;
            } else if (selfUpdated) {
                self.continueKernelUpdateAfterUserland = NO;
                self.pendingUserlandUpdates = nil;
                self.userlandInstallButton.enabled = NO;
                self.userlandSubtitle.textColor = [NSColor systemGreenColor];
                self.userlandInstallButton.title = @"重启中…";
                self.userlandSubtitle.stringValue = @"✓ UniXNU Updater 已更新，正在自动重新打开新版…";
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    NSTask *openTask = [[NSTask alloc] init];
                    openTask.launchPath = @"/usr/bin/open";
                    openTask.arguments = @[@"-n", @"/Applications/UniXNU Updater.app"];
                    @try { [openTask launch]; } @catch (NSException *e) {}
                    [NSApp terminate:nil];
                });
            } else if (remaining.count > 0) {
                self.pendingUserlandUpdates = remaining;
                [self refreshUserlandCardUI];
                NSString *doneNote = nil;
                if (dispatchedCount > 0 && (installedCount + stagedCount) == 0) {
                    doneNote = [NSString stringWithFormat:@"已触发 %lu 项组件云端构建，约 3–8 分钟后点「检查更新」即可安装", (unsigned long)dispatchedCount];
                    self.userlandSubtitle.textColor = [NSColor systemGreenColor];
                    self.userlandSubtitle.stringValue = doneNote;
                } else {
                    doneNote = (installedCount == 0 && stagedCount > 0)
                        ? [NSString stringWithFormat:@"已校验暂存 %lu 项，尚余 %lu 项可更新", (unsigned long)stagedCount, (unsigned long)remaining.count]
                        : [NSString stringWithFormat:@"已完成 %lu 项，尚余 %lu 项可更新", (unsigned long)(installedCount + stagedCount + dispatchedCount), (unsigned long)remaining.count];
                }
                [self postNotification:@"UniXNU 组件任务已处理" body:doneNote];
            } else {
                self.pendingUserlandUpdates = nil;
                self.userlandInstallButton.enabled = NO;
                self.userlandSubtitle.textColor = [NSColor systemGreenColor];
                if (dispatchedCount > 0 && installedCount == 0 && stagedCount == 0) {
                    self.userlandInstallButton.title = @"构建中…";
                    self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"✓ 已触发 %lu 项组件云端构建，约 3–8 分钟后点「检查更新」即可安装", (unsigned long)dispatchedCount];
                    [self postNotification:@"UniXNU 组件云端构建已启动"
                                      body:[NSString stringWithFormat:@"已为你的个人仓库触发 %lu 项组件构建，完成后点「检查更新」即可一键安装。", (unsigned long)dispatchedCount]];
                } else if (installedCount == 0 && stagedCount > 0) {
                    self.userlandInstallButton.title = @"已暂存";
                    self.userlandSubtitle.stringValue = @"✓ 已校验并暂存 NativeAdrenoMetalV2.bundle（需配套 gpuaddon + trustcache 打包）";
                    [self postNotification:@"UniXNU GPU 组件已暂存"
                                      body:@"NativeAdrenoMetalV2.bundle 已通过 SHA-256 与签名校验并暂存（需随 gpuaddon + trustcache 打包生效）。"];
                } else if (stagedCount > 0) {
                    self.userlandInstallButton.title = @"已完成";
                    self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"✓ 已热更新 %lu 项组件，另暂存 %lu 项（需配套 trustcache）", (unsigned long)installedCount, (unsigned long)stagedCount];
                    [self postNotification:@"UniXNU 组件更新完成"
                                      body:[NSString stringWithFormat:@"已完成 %lu 项热更新，并校验暂存 %lu 项组件包。", (unsigned long)installedCount, (unsigned long)stagedCount]];
                } else {
                    self.userlandInstallButton.title = @"已安装";
                    self.userlandSubtitle.stringValue = [NSString stringWithFormat:@"✓ 已完成 %lu 项用户态组件热更新（无需重启，已生效）", (unsigned long)installedCount];
                    [self postNotification:@"UniXNU 用户态组件已更新"
                                      body:[NSString stringWithFormat:@"已完成 %lu 项组件安装并立即生效，无需重启。", (unsigned long)installedCount]];
                }
            }
            if (!errMsg && !selfUpdated && self.continueKernelUpdateAfterUserland) {
                self.continueKernelUpdateAfterUserland = NO;
                [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [self startUpdate:nil];
                });
            }
        });
    });
}

- (void)updateChannelUI {
    BOOL gh = [self isGitHubChannelSelected];
    BOOL lb = [self isLocalBuildChannelSelected];
    if (lb) {
        self.cloudBuildButton.hidden = NO;
        self.cloudBuildButton.title = self.localBuildLogPath.length ? @"查看日志" : @"本机设置";
        self.cloudBuildButton.enabled = YES;
        self.historyButton.enabled = NO;
    } else {
        self.cloudBuildButton.title = @"云端构建";
        self.cloudBuildButton.hidden = !gh;
        self.historyButton.enabled = gh && (self.ghSuccessfulRuns.count > 0);
    }
}

- (IBAction)closeVersionInfoSheet:(id)sender {
    if (self.versionInfoSheet) {
        [self.window endSheet:self.versionInfoSheet];
        self.versionInfoSheet = nil;
    }
}

- (IBAction)showCurrentVersionNotes:(id)sender {
    BOOL ok = NO, unboot = NO;
    NSString *act = nil, *tgt = nil;
    otaSlotSummary(&ok, &act, &tgt, &unboot);
    NSString *rawSlots = sysctlString("kern.unixnu_ota_slots");
    NSString *kver = @"未知";
    NSString *bootlun = @"";
    for (NSString *tok in [rawSlots componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]) {
        if ([tok hasPrefix:@"ver="]) kver = [tok substringFromIndex:4];
        else if ([tok hasPrefix:@"bootlun="]) bootlun = [tok substringFromIndex:8];
    }
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *lastVer = [ud stringForKey:@"lastFlashedVersion"] ?: @"";
    NSString *lastSha = [ud stringForKey:@"lastFlashedSha256"] ?: @"";
    NSString *lastNotes = [ud stringForKey:@"lastFlashedNotes"] ?: @"";
    NSString *shortSha = lastSha.length >= 16 ? [lastSha substringToIndex:16] : (lastSha.length ? lastSha : @"—");

    NSString *notes = lastNotes;
    if (notes.length == 0 && [self.upstreamChangelogJson isKindOfClass:[NSDictionary class]]) {
        NSArray *hist = [self.upstreamChangelogJson[@"history"] isKindOfClass:[NSArray class]] ? self.upstreamChangelogJson[@"history"] : nil;
        for (NSDictionary *item in hist) {
            NSString *v = item[@"version"] ?: @"";
            if ((lastVer.length && [v isEqualToString:lastVer]) || [v isEqualToString:kver]) {
                notes = item[@"notes"] ?: @"";
                break;
            }
        }
        if (notes.length == 0) {
            NSDictionary *lat = self.upstreamChangelogJson[@"latest"];
            if ([lat isKindOfClass:[NSDictionary class]]) notes = lat[@"notes"] ?: @"";
        }
    }
    if (notes.length == 0) {
        notes = @"• 原生 16 KiB 页模式 macOS 27.3 (26C5035r)，7.2 GiB 动态内存与官方 8/8 加密 Swap\n"
                @"• SM7675 Cortex-X4 双闸门调度 + EL0 SSBS=1 + 硬件加密（CPU 1,302 / 3,925）\n"
                @"• Adreno 732 NativeMetal 图形加速（Metal 10,516）+ SM7675 VPU 444 MHz 硬件解码\n"
                @"• DPU 9.x 3 层硬件叠加 + UBWC 4.0 + 硬件 VSync + 144 Hz / HiDPI + 自动亮度与原彩\n"
                @"• QSEED4 v3.2 硬件缩放 + 光标 DMA0 归一化 + uke-rotationsync 四向自动旋转\n"
                @"• WCN6750 Wi-Fi/蓝牙、内建四扬声器、USB OTG、原生触控/键盘套、Gunyah EL2 虚拟化";
    }

    NSString *appVer = appBundleVersionString();
    NSString *displayVer = lastVer.length ? lastVer : kver;

    const CGFloat sw = 444.0, sh = 472.0, spad = 20.0, scw = sw - spad * 2.0;
    NSPanel *sheet = [[NSPanel alloc] initWithContentRect:NSMakeRect(0, 0, sw, sh)
                                                styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskFullSizeContentView)
                                                  backing:NSBackingStoreBuffered
                                                    defer:NO];
    sheet.titlebarAppearsTransparent = YES;
    sheet.titleVisibility = NSWindowTitleHidden;
    self.versionInfoSheet = sheet;

    NSVisualEffectView *vfx = [[NSVisualEffectView alloc] initWithFrame:NSMakeRect(0, 0, sw, sh)];
    vfx.material = NSVisualEffectMaterialSheet;
    vfx.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    vfx.state = NSVisualEffectStateActive;
    sheet.contentView = vfx;

    // 1. Hero Header (macOS About / HyperOS card header style)
    NSBox *iconBadge = [[NSBox alloc] initWithFrame:NSMakeRect((sw - 54.0) / 2.0, sh - 76.0, 54.0, 54.0)];
    iconBadge.boxType = NSBoxCustom;
    iconBadge.cornerRadius = 14.0;
    iconBadge.borderWidth = 0.5;
    iconBadge.borderColor = [[NSColor controlAccentColor] colorWithAlphaComponent:0.25];
    iconBadge.fillColor = [[NSColor controlAccentColor] colorWithAlphaComponent:0.12];
    iconBadge.contentViewMargins = NSZeroSize;
    [vfx addSubview:iconBadge];

    NSImageView *heroIcon = [[NSImageView alloc] initWithFrame:NSMakeRect(7, 7, 40, 40)];
    if (@available(macOS 11.0, *)) {
        NSImage *img = [NSImage imageWithSystemSymbolName:@"cpu" accessibilityDescription:@"UniXNU"];
        NSImageSymbolConfiguration *cfg = [NSImageSymbolConfiguration configurationWithPointSize:28 weight:NSFontWeightMedium];
        heroIcon.image = [img imageWithSymbolConfiguration:cfg];
        heroIcon.contentTintColor = [NSColor controlAccentColor];
    }
    [iconBadge.contentView addSubview:heroIcon];

    NSTextField *heroTitle = [NSTextField labelWithString:[NSString stringWithFormat:@"UniXNU 16K · %@", displayVer]];
    heroTitle.frame = NSMakeRect(spad, sh - 108.0, scw, 26.0);
    heroTitle.alignment = NSTextAlignmentCenter;
    heroTitle.font = [NSFont systemFontOfSize:19.0 weight:NSFontWeightBold];
    [vfx addSubview:heroTitle];

    NSTextField *heroSub = [NSTextField labelWithString:[NSString stringWithFormat:@"%@ · 更新器 v%@", osBuildSummary(), appVer]];
    heroSub.frame = NSMakeRect(spad, sh - 128.0, scw, 16.0);
    heroSub.alignment = NSTextAlignmentCenter;
    heroSub.font = [NSFont systemFontOfSize:11.5];
    heroSub.textColor = [NSColor secondaryLabelColor];
    [vfx addSubview:heroSub];

    // 2. Spec Summary Card (3 clean key-value rows)
    NSBox *specCard = makeMacOS27Card(NSMakeRect(spad, sh - 234.0, scw, 94.0));
    [vfx addSubview:specCard];
    NSView *sc = specCard.contentView;

    NSArray<NSArray<NSString *> *> *rows = @[
        @[@"设备平台", [NSString stringWithFormat:@"Xiaomi Pad 7 (uke · SM7675 / %@ RAM)", detectedRamDisplayString()]],
        @[@"当前启动槽", [NSString stringWithFormat:@"槽位 %@%@ · 内核 %@",
                      act.length ? [act uppercaseString] : @"?",
                      bootlun.length ? [NSString stringWithFormat:@" (LUN%@)", bootlun] : @"",
                      kver]],
        @[@"镜像校验", [NSString stringWithFormat:@"SHA-256 %@…", shortSha]]
    ];
    for (NSUInteger i = 0; i < rows.count; i++) {
        CGFloat y = 66.0 - (CGFloat)i * 30.0;
        NSTextField *kl = [NSTextField labelWithString:rows[i][0]];
        kl.frame = NSMakeRect(14, y, 86, 17);
        kl.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightMedium];
        kl.textColor = [NSColor labelColor];
        [sc addSubview:kl];

        NSTextField *vl = [NSTextField labelWithString:rows[i][1]];
        vl.frame = NSMakeRect(102, y, scw - 116, 17);
        vl.alignment = NSTextAlignmentRight;
        vl.font = [NSFont systemFontOfSize:12.0];
        vl.textColor = [NSColor secondaryLabelColor];
        [sc addSubview:vl];

        if (i + 1 < rows.count) {
            [sc addSubview:makeSoftSep(NSMakeRect(14, y - 7.0, scw - 28, 0.5))];
        }
    }

    // 3. Release Notes Card (borderless transparent scrollable typography)
    NSBox *notesCard = makeMacOS27Card(NSMakeRect(spad, 54.0, scw, 172.0));
    [vfx addSubview:notesCard];
    NSView *nc = notesCard.contentView;

    NSTextField *ncTitle = [NSTextField labelWithString:@"更新内容与核心特性"];
    ncTitle.frame = NSMakeRect(14, 146, scw - 28, 17);
    ncTitle.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightSemibold];
    ncTitle.textColor = [NSColor secondaryLabelColor];
    [nc addSubview:ncTitle];

    [nc addSubview:makeSoftSep(NSMakeRect(14, 138, scw - 28, 0.5))];

    NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(10, 8, scw - 20, 124)];
    sv.hasVerticalScroller = YES;
    sv.drawsBackground = NO;
    sv.borderType = NSNoBorder;

    NSTextView *tv = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, scw - 34, 124)];
    tv.editable = NO;
    tv.selectable = YES;
    tv.drawsBackground = NO;
    tv.textContainerInset = NSMakeSize(4, 4);
    NSAttributedString *attr = renderMarkdownAttributedString(notes, 12.0);
    [tv.textStorage setAttributedString:attr];
    sv.documentView = tv;
    [nc addSubview:sv];

    // 4. Footer Done button
    NSButton *doneBtn = [NSButton buttonWithTitle:@"完成" target:self action:@selector(closeVersionInfoSheet:)];
    doneBtn.bezelStyle = NSBezelStyleRounded;
    doneBtn.keyEquivalent = @"\r";
    doneBtn.frame = NSMakeRect(sw - spad - 80.0, 14.0, 80.0, 28.0);
    [vfx addSubview:doneBtn];

    [self.window beginSheet:sheet completionHandler:nil];
}

- (IBAction)openHistoryRollback:(id)sender {
    if (self.busy || self.readyToReboot) return;
    if (self.ghSuccessfulRuns.count == 0) {
        NSAlert *a = [[NSAlert alloc] init];
        a.messageText = @"暂无可回退的云端历史构建";
        a.informativeText = @"请先切换到「GitHub Actions (个人仓库)」并至少完成一次成功构建，即可在这里选择任意历史构建产物一键回退。";
        [a addButtonWithTitle:@"好"];
        [a beginSheetModalForWindow:self.window completionHandler:nil];
        return;
    }

    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"历史版本回退 / 切换";
    alert.informativeText = @"从你个人仓库最近的 GitHub Actions 成功构建中选择任意历史版本。回退将写入非活动备用槽位，不影响当前健康系统槽。";

    NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 420, 64)];
    NSTextField *lbl = [NSTextField labelWithString:@"选择历史构建版本："];
    lbl.frame = NSMakeRect(0, 42, 420, 18);
    lbl.font = [NSFont systemFontOfSize:12.0];
    NSPopUpButton *pop = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(0, 10, 420, 26) pullsDown:NO];
    for (NSDictionary *r in self.ghSuccessfulRuns) {
        NSString *rnum = [NSString stringWithFormat:@"%@", r[@"run_number"] ?: @"?"];
        NSString *sha = r[@"head_sha"] ?: @"";
        NSString *shortSha = sha.length >= 7 ? [sha substringToIndex:7] : sha;
        NSString *branch = r[@"head_branch"] ?: @"main";
        NSString *dt = r[@"created_at"] ?: @"";
        if (dt.length >= 16) dt = [[dt substringToIndex:16] stringByReplacingOccurrencesOfString:@"T" withString:@" "];
        NSString *title = [NSString stringWithFormat:@"Run #%@ · %@ (%@) · %@", rnum, branch, shortSha, dt];
        [pop addItemWithTitle:title];
    }
    [box addSubview:lbl];
    [box addSubview:pop];
    alert.accessoryView = box;
    [alert addButtonWithTitle:@"加载此版本准备回退"];
    [alert addButtonWithTitle:@"取消"];

    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse resp) {
        if (resp != NSAlertFirstButtonReturn) return;
        NSInteger idx = pop.indexOfSelectedItem;
        if (idx < 0 || (NSUInteger)idx >= self.ghSuccessfulRuns.count) return;
        NSDictionary *chosen = self.ghSuccessfulRuns[(NSUInteger)idx];
        NSString *repo = [self ghUserRepo];
        NSString *pat = loadGitHubPAT();
        if (!repo.length || !pat.length) return;
        self.forceRollbackSelection = YES;
        [self.spinner startAnimation:nil];
        self.progressLabel.textColor = [NSColor systemOrangeColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"正在加载历史构建 Run #%@ 的产物清单…", chosen[@"run_number"]];
        NSString *sha = chosen[@"head_sha"] ?: @"";
        NSString *shortSha = sha.length >= 7 ? [sha substringToIndex:7] : sha;
        NSString *verLabel = [NSString stringWithFormat:@"回退 Run #%@ (%@)", chosen[@"run_number"], shortSha];
        NSString *notes = [NSString stringWithFormat:@"历史回退版本：Run #%@（分支 %@ · 提交 %@ · 构建时间 %@）\n将安全写入非活动备用槽并核验，重启后生效。",
                           chosen[@"run_number"], chosen[@"head_branch"] ?: @"main", shortSha, chosen[@"created_at"] ?: @""];
        [self fetchArtifactsForRun:chosen repo:repo pat:pat upVer:verLabel upNotes:notes activeRun:nil notify:NO];
    }];
}

- (IBAction)setQuickExpiryDays:(NSButton *)sender {
    NSInteger days = sender.tag;
    NSDate *dt = [NSDate dateWithTimeIntervalSinceNow:(NSTimeInterval)days * 86400.0];
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    df.dateFormat = @"yyyy-MM-dd";
    self.configExpiryField.stringValue = [df stringFromDate:dt];
}

- (IBAction)openGitHubConfig:(id)sender {
    if ([self isLocalBuildChannelSelected]) {
        [self openLocalBuildConfig:sender];
        return;
    }
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"配置个人 GitHub Actions 更新源";
    NSString *sepBackend = nil, *sepDiag = nil;
    BOOL sepAppVault = NO;
    probeMinimalSepStatus(&sepBackend, &sepDiag, &sepAppVault);
    alert.informativeText = sepAppVault
        ? [NSString stringWithFormat:@"令牌与 Ed25519 验签公钥由本地 MinimalAppleSEP (%@ · UXP3 硬件绑定) 密封，不上传第三方。", sepBackend]
        : @"令牌与 Ed25519 验签公钥加密保存在本机（UXP2 设备绑定 AES-256），不上传第三方。";

    NSView *box = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 484, 316)];

    NSTextField *lSep = [NSTextField labelWithString:@"本地安全密封:"];
    lSep.frame = NSMakeRect(0, 290, 142, 18);
    lSep.font = [NSFont systemFontOfSize:12.0];
    NSString *sepText = sepAppVault
        ? [NSString stringWithFormat:@"● MinimalAppleSEP (%@ · UXP3 硬件绑定)", sepBackend ?: @"qtee-rpmb"]
        : @"○ UXP2 设备绑定（内核未启用 SEP AppVault）";
    NSTextField *vSep = [NSTextField labelWithString:sepText];
    vSep.frame = NSMakeRect(150, 290, 334, 18);
    vSep.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    vSep.textColor = sepAppVault ? [NSColor systemGreenColor] : [NSColor secondaryLabelColor];
    vSep.lineBreakMode = NSLineBreakByTruncatingTail;

    NSTextField *l1 = [NSTextField labelWithString:@"我的仓库 (owner/repo):"];
    l1.frame = NSMakeRect(0, 258, 142, 18);
    l1.font = [NSFont systemFontOfSize:12.0];
    NSTextField *fRepo = [[NSTextField alloc] initWithFrame:NSMakeRect(150, 256, 334, 22)];
    fRepo.placeholderString = @"your-name/UniXNU-uke-macOS";
    fRepo.stringValue = [self ghUserRepo];

    NSTextField *l2 = [NSTextField labelWithString:@"上游更新源:"];
    l2.frame = NSMakeRect(0, 224, 142, 18);
    l2.font = [NSFont systemFontOfSize:12.0];
    NSTextField *fUp = [[NSTextField alloc] initWithFrame:NSMakeRect(150, 222, 334, 22)];
    fUp.placeholderString = kDefaultUpstreamRepo;
    fUp.stringValue = [self ghUpstreamRepo];

    NSTextField *l3 = [NSTextField labelWithString:@"构建工作流:"];
    l3.frame = NSMakeRect(0, 190, 142, 18);
    l3.font = [NSFont systemFontOfSize:12.0];
    NSComboBox *fWf = [[NSComboBox alloc] initWithFrame:NSMakeRect(150, 188, 334, 24)];
    [fWf addItemsWithObjectValues:@[@"build-kernel-linux.yml", @"build-kernel-min.yml", @"package.yml", @"build-kernel.yml"]];
    fWf.stringValue = [self ghWorkflowFile];

    NSTextField *lRam = [NSTextField labelWithString:@"内存规格 (RAM SKU):"];
    lRam.frame = NSMakeRect(0, 154, 142, 18);
    lRam.font = [NSFont systemFontOfSize:12.0];
    NSPopUpButton *fRam = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(150, 151, 334, 24) pullsDown:NO];
    [fRam addItemsWithTitles:@[
        [NSString stringWithFormat:@"自动检测 (推荐 · %@)", detectedRamDisplayString()],
        @"8 GB",
        @"12 GB"
    ]];
    NSString *curRamPref = [self ramSkuPreference];
    if ([curRamPref isEqualToString:@"8g"]) {
        [fRam selectItemAtIndex:1];
    } else if ([curRamPref isEqualToString:@"12g"]) {
        [fRam selectItemAtIndex:2];
    } else {
        [fRam selectItemAtIndex:0];
    }

    NSTextField *l4 = [NSTextField labelWithString:@"GitHub PAT (加密保存):"];
    l4.frame = NSMakeRect(0, 118, 142, 18);
    l4.font = [NSFont systemFontOfSize:12.0];
    NSSecureTextField *fPat = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(150, 116, 304, 22)];
    fPat.placeholderString = @"github_pat_... (支持 Command+V)";
    fPat.stringValue = loadGitHubPAT();

    NSButton *helpBtn = [[NSButton alloc] initWithFrame:NSMakeRect(459, 114, 25, 25)];
    helpBtn.bezelStyle = NSBezelStyleHelpButton;
    helpBtn.title = @"";
    helpBtn.toolTip = @"查看 GitHub PAT 创建步骤并跳转";
    helpBtn.target = self;
    helpBtn.action = @selector(showGitHubPATHelp:);

    NSTextField *l5 = [NSTextField labelWithString:@"PAT 到期提醒 (可选):"];
    l5.frame = NSMakeRect(0, 82, 142, 18);
    l5.font = [NSFont systemFontOfSize:12.0];
    NSTextField *fExp = [[NSTextField alloc] initWithFrame:NSMakeRect(150, 80, 158, 22)];
    fExp.placeholderString = @"YYYY-MM-DD";
    fExp.stringValue = [[NSUserDefaults standardUserDefaults] stringForKey:@"ghPatExpiryDate"] ?: @"";
    self.configExpiryField = fExp;

    NSButton *b30 = [NSButton buttonWithTitle:@"30天" target:self action:@selector(setQuickExpiryDays:)];
    b30.bezelStyle = NSBezelStyleRounded; b30.controlSize = NSControlSizeSmall; b30.tag = 30;
    b30.frame = NSMakeRect(316, 80, 52, 21);
    NSButton *b90 = [NSButton buttonWithTitle:@"90天" target:self action:@selector(setQuickExpiryDays:)];
    b90.bezelStyle = NSBezelStyleRounded; b90.controlSize = NSControlSizeSmall; b90.tag = 90;
    b90.frame = NSMakeRect(374, 80, 52, 21);
    NSButton *b365 = [NSButton buttonWithTitle:@"1年" target:self action:@selector(setQuickExpiryDays:)];
    b365.bezelStyle = NSBezelStyleRounded; b365.controlSize = NSControlSizeSmall; b365.tag = 365;
    b365.frame = NSMakeRect(432, 80, 52, 21);

    NSTextField *lEd = [NSTextField labelWithString:@"Ed25519 验签公钥:"];
    lEd.frame = NSMakeRect(0, 44, 142, 18);
    lEd.font = [NSFont systemFontOfSize:12.0];
    NSTextField *fEd = [[NSTextField alloc] initWithFrame:NSMakeRect(150, 42, 334, 22)];
    fEd.placeholderString = @"uxed1:... (可选，留空不强制验签)";
    fEd.font = [NSFont monospacedSystemFontOfSize:10.5 weight:NSFontWeightRegular];
    fEd.stringValue = loadTrustedEd25519PubKeyString(NULL);

    NSTextField *tip = [NSTextField labelWithString:@"填入发布者 Ed25519 公钥后，将强制校验 Release、ota-changelog.json 与 OTA 镜像的 .sig 签名（防篡改/防注入）。"];
    tip.frame = NSMakeRect(0, 4, 484, 30);
    tip.font = [NSFont systemFontOfSize:10.5];
    tip.textColor = [NSColor secondaryLabelColor];
    tip.maximumNumberOfLines = 2;

    for (NSView *v in @[lSep, vSep, l1, fRepo, l2, fUp, l3, fWf, lRam, fRam, l4, fPat, helpBtn, l5, fExp, b30, b90, b365, lEd, fEd, tip]) [box addSubview:v];
    alert.accessoryView = box;
    [alert addButtonWithTitle:@"保存"];
    [alert addButtonWithTitle:@"取消"];

    if ([alert runModal] == NSAlertFirstButtonReturn) {
        NSString *edInput = [fEd.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (edInput.length > 0 && !saveTrustedEd25519PubKeyString(edInput)) {
            NSAlert *badEd = [[NSAlert alloc] init];
            badEd.alertStyle = NSAlertStyleWarning;
            badEd.messageText = @"Ed25519 公钥格式无效";
            badEd.informativeText = @"请填入 uxed1:<base64> 或 64 位十六进制 Ed25519 公钥（其余配置仍将保存）。";
            [badEd addButtonWithTitle:@"好"];
            [badEd runModal];
        } else if (edInput.length == 0) {
            saveTrustedEd25519PubKeyString(@"");
        }
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:normalizeGitHubRepo(fRepo.stringValue) forKey:@"ghUserRepo"];
        [ud setObject:normalizeGitHubRepo(fUp.stringValue) forKey:@"ghUpstreamRepo"];
        [ud setObject:[fWf.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
               forKey:@"ghWorkflowFile"];
        NSInteger ramIdx = fRam.indexOfSelectedItem;
        NSString *ramPref = (ramIdx == 1) ? @"8g" : ((ramIdx == 2) ? @"12g" : @"auto");
        [ud setObject:ramPref forKey:@"ramSkuPreference"];
        [ud setObject:[fExp.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
               forKey:@"ghPatExpiryDate"];
        [ud synchronize];
        saveGitHubPAT(fPat.stringValue);
        if ([self isGitHubChannelSelected]) {
            [self checkForUpdate:nil];
        }
    }
    self.configExpiryField = nil;
}

- (IBAction)showGitHubPATHelp:(id)sender {
    NSAlert *help = [[NSAlert alloc] init];
    help.alertStyle = NSAlertStyleInformational;
    help.messageText = @"如何创建 GitHub PAT 密钥";
    help.informativeText =
        @"步骤 1：点下方「打开 GitHub 创建页面」并登录账号。\n\n"
        @"步骤 2：填写「Token name（令牌名称）」\n"
        @"   随便起个好记的名字，例如：UniXNU-OTA\n\n"
        @"步骤 3：选择「Expiration（过期时间）」\n"
        @"   建议选 90 days 或 Custom（最长 1 年）；回来后顺手点配置里的「90天 / 1年」按钮，到期前 7 天会自动提醒你续期。\n\n"
        @"步骤 4：设置「Repository access（仓库范围）」\n"
        @"   点选 Only select repositories → 下拉只勾选你自己的 UniXNU-uke-macOS 仓库。\n\n"
        @"步骤 5：添加权限（最关键！）\n"
        @"   在 Permissions 里先点击「+ Add permissions」按钮，勾选并设置：\n"
        @"   • 仅下载更新：添加 Actions → 设为 Read-only\n"
        @"   • 启用「一键云端构建」：添加 Actions → Read and write，再添加 Contents → Read and write\n\n"
        @"步骤 6：滚到页面最底部点绿色「Generate token」（弹出确认再点一次），复制以 github_pat_ 开头的密钥，回来按 Command+V 粘贴保存即可。";
    [help addButtonWithTitle:@"打开 GitHub 创建页面"];
    [help addButtonWithTitle:@"我知道了"];
    if ([help runModal] == NSAlertFirstButtonReturn) {
        [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://github.com/settings/personal-access-tokens/new"]];
    }
}

- (void)refreshSlotStatus {
    BOOL ok = NO, tgtUnboot = NO;
    NSString *act = nil, *tgt = nil;
    self.slotStatusLabel.stringValue = otaSlotSummary(&ok, &act, &tgt, &tgtUnboot);
    self.slotStatusLabel.textColor = ok ? [NSColor systemGreenColor] : [NSColor secondaryLabelColor];

    if (ok && act.length > 0) {
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        NSString *pendingSlot = [ud stringForKey:@"pendingTargetSlot"];
        NSString *pendingVer  = [ud stringForKey:@"pendingVersion"] ?: @"上次更新";
        if (pendingSlot.length > 0 && !self.readyToReboot) {
            if ([act isEqualToString:pendingSlot]) {
                [ud removeObjectForKey:@"pendingTargetSlot"];
                [ud removeObjectForKey:@"pendingVersion"];
                [ud synchronize];
                self.rollbackBanner = nil;
            } else if (tgtUnboot || ![act isEqualToString:pendingSlot]) {
                [ud removeObjectForKey:@"pendingTargetSlot"];
                [ud removeObjectForKey:@"pendingVersion"];
                [ud removeObjectForKey:@"lastFlashedSha256"];
                [ud synchronize];
                self.rollbackBanner = [NSString stringWithFormat:@"更新失败已回滚：%@ 无法启动，已自动回滚至健康槽位 %@",
                                       pendingVer, [act uppercaseString]];
                [self postNotification:@"UniXNU 更新失败已回滚"
                                  body:[NSString stringWithFormat:@"%@ 启动失败，已自动回滚至健康槽位 %@", pendingVer, [act uppercaseString]]];
            }
        }
    }
}

- (void)postNotification:(NSString *)title body:(NSString *)body {
    NSTask *task = [[NSTask alloc] init];
    task.launchPath = @"/usr/bin/osascript";
    task.arguments = @[
        @"-e", @"on run argv",
        @"-e", @"display notification (item 2 of argv) with title (item 1 of argv) sound name \"Glass\"",
        @"-e", @"end run",
        @"--", title ?: @"", body ?: @""
    ];
    @try { [task launch]; } @catch (NSException *e) {}
}

- (void)setNotesMarkdown:(NSString *)raw {
    self.notesLabel.attributedStringValue = renderMarkdownAttributedString(raw ?: @"", 12.0);
}

- (IBAction)channelChanged:(id)sender {
    NSInteger targetIdx = self.channelPopup.indexOfSelectedItem;
    if (self.localBuildRunning) {
        [self.channelPopup selectItemAtIndex:self.lastChannelIndex];
        self.progressLabel.textColor = [NSColor systemOrangeColor];
        self.progressLabel.stringValue = @"本机编译正在进行中，请等待完成或先点击「取消编译」";
        return;
    }
    if (!self.localChannelUnlocked && targetIdx == 0) {
        [self.channelPopup selectItemAtIndex:1];
        self.progressLabel.textColor = [NSColor secondaryLabelColor];
        self.progressLabel.stringValue = @"本地局域网通道已默认锁定，请在稳定版 / 快更版 / 本机编译之间切换";
        return;
    }
    if (targetIdx == 3) {
        [self stopCloudBuildPolling];
        [self handleSwitchToLocalBuildChannel];
        return;
    }
    self.lastChannelIndex = targetIdx;
    [[NSUserDefaults standardUserDefaults] setInteger:targetIdx forKey:@"otaChannelIndex"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [self updateChannelUI];
    if (![self isGitHubChannelSelected]) {
        [self stopCloudBuildPolling];
        if (!self.busy && !self.readyToReboot) {
            self.checkButton.enabled = YES;
            self.cloudBuildButton.enabled = YES;
            [self.progressBar stopAnimation:nil];
            self.progressBar.hidden = YES;
        }
        [self checkForUpdate:sender];
    } else if ([self ghUserRepo].length == 0 || loadGitHubPAT().length == 0) {
        [self openGitHubConfig:nil];
    } else {
        [self checkForUpdate:sender];
    }
}

- (IBAction)dryRunToggled:(id)sender {
    if (self.dryRunSwitch.state == NSControlStateValueOff) {
        if (!kernelSupportsOtaFlash()) {
            self.dryRunSwitch.state = NSControlStateValueOn;
            self.progressLabel.textColor = [NSColor secondaryLabelColor];
            self.progressLabel.stringValue = @"当前内核不支持 LUN4 写盘（需 r82b+），已保持演练模式";
        } else {
            self.progressLabel.textColor = [NSColor systemOrangeColor];
            self.progressLabel.stringValue = kernelSupportsOtaSlotCtrl()
                ? @"已切换至完整 A/B OTA：写备用槽 → 回读核验 → 切槽重启"
                : @"已切换至 Stage 2a：仅写非活动备用槽并回读核验（不切槽）";
        }
    } else {
        self.progressLabel.textColor = [NSColor secondaryLabelColor];
        self.progressLabel.stringValue = @"已开启 A/B 安全演练模式（仅下载暂存，不写盘）";
    }
}

// ── GitHub API helpers ──────────────────────────────────────────────────────

- (NSMutableURLRequest *)githubRequest:(NSString *)urlStr method:(NSString *)method pat:(NSString *)pat {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:20.0];
    req.HTTPMethod = method ?: @"GET";
    [req setValue:@"no-cache" forHTTPHeaderField:@"Cache-Control"];
    [req setValue:@"application/vnd.github+json" forHTTPHeaderField:@"Accept"];
    [req setValue:@"2022-11-28" forHTTPHeaderField:@"X-GitHub-Api-Version"];
    [req setValue:@"UniXNU-Updater/0.3" forHTTPHeaderField:@"User-Agent"];
    if (pat.length > 0) {
        [req setValue:[NSString stringWithFormat:@"Bearer %@", pat] forHTTPHeaderField:@"Authorization"];
    }
    return req;
}

- (void)fetchUpstreamChangelogWithPAT:(NSString *)pat completion:(void (^)(NSString *ver, NSString *notes))done {
    NSString *up = [self ghUpstreamRepo];
    NSString *relUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/releases/latest", up];
    NSString *tagsUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/tags?per_page=1", up];
    NSString *shaUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/commits/main", up];

    dispatch_group_t grp = dispatch_group_create();
    __block NSString *jsonVer = nil, *jsonNotes = nil;
    __block NSString *relVer = nil, *relNotes = nil;
    __block NSString *latestTag = nil;
    __block NSString *upMainSha = nil;
    __block NSDictionary *catalogDict = nil;

    dispatch_group_enter(grp);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSData *data = [self fetchPublicRepoFileRawOrAPI:up path:@"ota-catalog.json"];
        if (data.length > 0) {
            BOOL catTrusted = YES;
            uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
            if (loadTrustedEd25519PubKey32(edPub, NULL)) {
                NSData *sd = [self fetchPublicRepoFileRawOrAPI:up path:@"ota-catalog.json.sig"];
                NSString *csig = sd.length ? [[NSString alloc] initWithData:sd encoding:NSUTF8StringEncoding] : nil;
                catTrusted = (csig.length > 0 && verifyEd25519ManifestSignature(data, csig, edPub));
            }
            if (catTrusted) {
                NSDictionary *cj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                if ([cj isKindOfClass:[NSDictionary class]]) {
                    catalogDict = cj;
                }
            }
        }
        dispatch_group_leave(grp);
    });

    dispatch_group_enter(grp);
    NSMutableURLRequest *rtag = [self githubRequest:tagsUrl method:@"GET" pat:nil]; // 上游为公开仓库，勿带个人 PAT（细粒度 PAT 可能只授权了个人 Fork，会 404/403）
    [[[NSURLSession sharedSession] dataTaskWithRequest:rtag completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        if (!err && data && hr.statusCode == 200) {
            NSArray *arr = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([arr isKindOfClass:[NSArray class]] && arr.count > 0) {
                NSDictionary *first = arr[0];
                if ([first isKindOfClass:[NSDictionary class]] && [first[@"name"] isKindOfClass:[NSString class]]) {
                    latestTag = first[@"name"];
                }
            }
        }
        dispatch_group_leave(grp);
    }] resume];

    dispatch_group_enter(grp);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSData *data = [self fetchPublicRepoFileRawOrAPI:up path:@"ota-changelog.json"];
        if (data.length > 0) {
            BOOL changelogTrusted = YES;
            uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
            if (loadTrustedEd25519PubKey32(edPub, NULL)) {
                NSData *sd = [self fetchPublicRepoFileRawOrAPI:up path:@"ota-changelog.json.sig"];
                NSString *csig = sd.length ? [[NSString alloc] initWithData:sd encoding:NSUTF8StringEncoding] : nil;
                changelogTrusted = (csig.length > 0 && verifyEd25519ManifestSignature(data, csig, edPub));
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]]) {
                if (changelogTrusted) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        self.upstreamChangelogJson = j;
                        [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
                    });
                }
                NSDictionary *latest = [j[@"latest"] isKindOfClass:[NSDictionary class]] ? j[@"latest"] : nil;
                if ([latest isKindOfClass:[NSDictionary class]]) {
                    jsonVer = latest[@"version"];
                    jsonNotes = latest[@"notes"];
                }
            }
        }
        dispatch_group_leave(grp);
    });

    dispatch_group_enter(grp);
    NSMutableURLRequest *r2 = [self githubRequest:relUrl method:@"GET" pat:nil];
    [[[NSURLSession sharedSession] dataTaskWithRequest:r2 completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        if (!err && data && hr.statusCode == 200) {
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]]) {
                relVer = j[@"tag_name"];
                NSString *body = j[@"body"];
                if ([body isKindOfClass:[NSString class]] && body.length > 0) {
                    relNotes = body;
                }
            }
        }
        dispatch_group_leave(grp);
    }] resume];

    dispatch_group_enter(grp);
    NSMutableURLRequest *r3 = [self githubRequest:shaUrl method:@"GET" pat:nil];
    [r3 setValue:@"application/vnd.github.sha" forHTTPHeaderField:@"Accept"];
    [[[NSURLSession sharedSession] dataTaskWithRequest:r3 completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        if (!err && data && hr.statusCode == 200) {
            NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (s.length >= 7 && s.length <= 64) {
                upMainSha = s;
            }
        }
        dispatch_group_leave(grp);
    }] resume];

    dispatch_group_notify(grp, dispatch_get_main_queue(), ^{
        if (catalogDict) {
            self.upstreamCatalogJson = catalogDict;
            [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
        }
        if (latestTag.length > 0) self.upstreamLatestTag = latestTag;

        BOOL fastTrack = [self isFastTrackSelected];
        NSDictionary *stableCh = [catalogDict[@"channels"][@"stable"] isKindOfClass:[NSDictionary class]]
            ? catalogDict[@"channels"][@"stable"] : nil;
        NSString *catStableVer = [stableCh[@"version"] isKindOfClass:[NSString class]] ? stableCh[@"version"] : @"";
        NSString *catStableNotes = [stableCh[@"notes"] isKindOfClass:[NSString class]] ? stableCh[@"notes"] : @"";

        NSString *ver = @"";
        NSString *notes = @"";
        if (fastTrack) {
            ver = latestTag.length > 0 ? latestTag : (jsonVer.length > 0 ? jsonVer : (relVer ?: @""));
            NSString *shortSha = upMainSha.length >= 7 ? [upMainSha substringToIndex:7] : @"";
            if (shortSha.length > 0) {
                ver = ver.length > 0 ? [NSString stringWithFormat:@"%@ (快更 %@)", ver, shortSha] : [NSString stringWithFormat:@"快更 %@", shortSha];
            }
            notes = jsonNotes.length > 0 ? jsonNotes : (catStableNotes.length > 0 ? catStableNotes : (relNotes ?: @""));
        } else {
            ver = catStableVer.length > 0 ? catStableVer : (jsonVer.length > 0 ? jsonVer : (relVer ?: @""));
            notes = catStableNotes.length > 0 ? catStableNotes : (jsonNotes.length > 0 ? jsonNotes : (relNotes ?: @""));
            if (relNotes.length > 0 && relVer.length > 0 && ![relVer isEqualToString:ver]) {
                notes = [NSString stringWithFormat:@"%@\n[Release %@] %@", notes, relVer, relNotes];
            }
        }
        self.upstreamLatestVersion = ver;
        self.upstreamLatestNotes = notes;
        if (upMainSha.length >= 7) self.upstreamMainSha = upMainSha;
        done(ver, notes);
    });
}

static void parseInlineReleaseVerify(NSString *body, NSString **shaOut, NSString **sigOut) {
    if (shaOut) *shaOut = nil;
    if (sigOut) *sigOut = nil;
    if (![body isKindOfClass:[NSString class]] || body.length == 0) return;
    NSRange startR = [body rangeOfString:@"<!-- unixnu-ota-verify"];
    if (startR.location == NSNotFound) return;
    NSUInteger searchFrom = NSMaxRange(startR);
    NSRange endR = [body rangeOfString:@"-->" options:0 range:NSMakeRange(searchFrom, body.length - searchFrom)];
    NSString *block = (endR.location != NSNotFound)
        ? [body substringWithRange:NSMakeRange(searchFrom, endR.location - searchFrom)]
        : [body substringFromIndex:searchFrom];
    for (NSString *rawLine in [block componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([line hasPrefix:@"sha256:"]) {
            NSString *v = parseFirstSha256HexFromText([line substringFromIndex:7]);
            if (isValidSha256Hex(v) && shaOut) *shaOut = v;
        } else if ([line hasPrefix:@"ed25519_sig:"]) {
            NSString *v = [[line substringFromIndex:12] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([v hasPrefix:@"uxsig1:"] && sigOut) *sigOut = v;
        }
    }
}

static NSString *stripInlineReleaseVerify(NSString *body) {
    if (![body isKindOfClass:[NSString class]] || body.length == 0) return @"";
    NSRange startR = [body rangeOfString:@"<!-- unixnu-ota-verify"];
    if (startR.location == NSNotFound) return [body stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSUInteger searchFrom = NSMaxRange(startR);
    NSRange endR = [body rangeOfString:@"-->" options:0 range:NSMakeRange(searchFrom, body.length - searchFrom)];
    NSString *cleaned = (endR.location != NSNotFound)
        ? [body stringByReplacingCharactersInRange:NSMakeRange(startR.location, NSMaxRange(endR) - startR.location) withString:@""]
        : [body substringToIndex:startR.location];
    return [cleaned stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

- (void)fetchUpdaterSelfUpdateNotify:(BOOL)shouldNotify {
    // 自更新探测走公开 GitHub REST API，不依赖用户个人 Fork/PAT。
    // 优先从 Release body 内联的 <!-- unixnu-ota-verify --> 读取 sha256 与 Ed25519 签名，
    // 避免检查更新阶段访问 objects.githubusercontent.com 超时导致静默丢失更新；旧版 Release 自动回退到附件。
    NSString *listUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/releases?per_page=10", kUpdaterSelfRepo];
    // 官方 Updater 仓库是公开的：故意不带个人 PAT，避免细粒度 PAT 只授权个人 Fork 时查不到官方 Release
    NSMutableURLRequest *req = [self githubRequest:listUrl method:@"GET" pat:nil];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        if (err || !data || hr.statusCode != 200) {
            NSString *st = [NSString stringWithFormat:@"api-error (http=%ld, err=%@)",
                            (long)hr.statusCode, err ? err.localizedDescription : @"none"];
            dispatch_async(dispatch_get_main_queue(), ^{ self.selfUpdateProbeStatus = st; });
            return; // 网络/限流失败时保留已有检测结果
        }
        NSDictionary *best = nil;
        id arr = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([arr isKindOfClass:[NSArray class]]) {
            for (NSDictionary *j in arr) {
                if (![j isKindOfClass:[NSDictionary class]]) continue;
                if ([j[@"draft"] boolValue] || [j[@"prerelease"] boolValue]) continue;
                NSString *tag = [j[@"tag_name"] isKindOfClass:[NSString class]] ? j[@"tag_name"] : @"";
                if (tag.length == 0) continue;
                if (compareSemVer(tag, appBundleVersionString()) != NSOrderedDescending) continue;
                if (!best || compareSemVer(tag, best[@"tag_name"]) == NSOrderedDescending) best = j;
            }
        }
        NSDictionary *selfUpdateDict = nil;
        NSString *probeStatus = [NSString stringWithFormat:@"up-to-date (current=%@)", appBundleVersionString()];
        if (best) {
            NSString *tag = best[@"tag_name"];
            NSString *rawBody = [best[@"body"] isKindOfClass:[NSString class]] ? best[@"body"] : @"";
            NSArray *assets = [best[@"assets"] isKindOfClass:[NSArray class]] ? best[@"assets"] : nil;
            NSString *zipUrl = nil, *shaUrlAsset = nil, *sigUrlAsset = nil;
            NSNumber *zipSize = @0;
            for (NSDictionary *a in assets) {
                NSString *an = [a[@"name"] lowercaseString] ?: @"";
                if ([an hasSuffix:@".zip"]) {
                    zipUrl = a[@"browser_download_url"];
                    zipSize = a[@"size"] ?: @0;
                } else if ([an hasSuffix:@".sha256"]) {
                    shaUrlAsset = a[@"browser_download_url"];
                } else if ([an hasSuffix:@".zip.sig"] || [an hasSuffix:@".sig"]) {
                    sigUrlAsset = a[@"browser_download_url"];
                }
            }
            if (zipUrl.length > 0) {
                NSString *inlineSha = nil, *inlineSig = nil;
                parseInlineReleaseVerify(rawBody, &inlineSha, &inlineSig);
                __block NSString *shaHex = inlineSha;
                __block NSString *sigText = inlineSig ?: @"";
                NSString *verifySource = (inlineSha.length > 0 && inlineSig.length > 0) ? @"inline-body" : @"assets";

                if (!isValidSha256Hex(shaHex) && shaUrlAsset.length > 0) {
                    dispatch_semaphore_t ssem = dispatch_semaphore_create(0);
                    NSURLRequest *sreq = [NSURLRequest requestWithURL:[NSURL URLWithString:shaUrlAsset]
                                                          cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                      timeoutInterval:10.0];
                    [[[NSURLSession sharedSession] dataTaskWithRequest:sreq completionHandler:^(NSData *sd, NSURLResponse *sr, NSError *se) {
                        NSHTTPURLResponse *shr = (NSHTTPURLResponse *)sr;
                        if (!se && sd && shr.statusCode == 200) {
                            NSString *stxt = [[NSString alloc] initWithData:sd encoding:NSUTF8StringEncoding];
                            shaHex = parseFirstSha256HexFromText(stxt);
                        }
                        dispatch_semaphore_signal(ssem);
                    }] resume];
                    dispatch_semaphore_wait(ssem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)));
                }

                if (sigText.length == 0 && sigUrlAsset.length > 0) {
                    dispatch_semaphore_t gsem = dispatch_semaphore_create(0);
                    NSURLRequest *greq = [NSURLRequest requestWithURL:[NSURL URLWithString:sigUrlAsset]
                                                          cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                      timeoutInterval:10.0];
                    [[[NSURLSession sharedSession] dataTaskWithRequest:greq completionHandler:^(NSData *gd, NSURLResponse *gr, NSError *ge) {
                        NSHTTPURLResponse *ghr = (NSHTTPURLResponse *)gr;
                        if (!ge && gd && ghr.statusCode == 200) {
                            NSString *gtxt = [[NSString alloc] initWithData:gd encoding:NSUTF8StringEncoding];
                            sigText = [gtxt stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
                        }
                        dispatch_semaphore_signal(gsem);
                    }] resume];
                    dispatch_semaphore_wait(gsem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)));
                }
                uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
                BOOL needsSig = loadTrustedEd25519PubKey32(edPub, NULL);
                // 在展示更新前就先校验「sha256 清单 + Ed25519 签名」的一致性，避免向用户推送无法安装的包
                BOOL shaOk = isValidSha256Hex(shaHex);
                BOOL sigOk = !needsSig || (shaOk && verifyEd25519FileSignature(shaHex, sigText, edPub));
                if (shaOk && sigOk) {
                    NSString *cleanBody = stripInlineReleaseVerify(rawBody);
                    NSString *body = cleanBody.length > 0
                        ? cleanBody : @"包含稳定性修复与新特性，更新完成后将自动重启本应用。";
                    NSMutableDictionary *su = [@{
                        @"id": @"unixnu-updater-self",
                        @"name": @"UniXNU Updater",
                        @"category": @"app",
                        @"version": tag,
                        @"kind": @"app_self_update",
                        @"url": zipUrl,
                        @"size_bytes": zipSize,
                        @"sha256": shaHex,
                        @"install_path": @"/Applications/UniXNU Updater.app",
                        @"notes": body,
                    } mutableCopy];
                    if (sigText.length > 0) su[@"ed25519_sig"] = sigText;
                    selfUpdateDict = su;
                    probeStatus = [NSString stringWithFormat:@"available (%@, source=%@, sig=ok)", tag, verifySource];
                } else {
                    probeStatus = [NSString stringWithFormat:@"verify-failed (%@, source=%@, sha=%@, sig=%@)",
                                   tag, verifySource, shaOk ? @"ok" : @"missing/timeout",
                                   sigText.length > 0 ? (sigOk ? @"ok" : @"invalid") : @"missing/timeout"];
                }
            } else {
                probeStatus = [NSString stringWithFormat:@"missing-zip-asset (%@)", tag];
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.selfUpdateProbeStatus = probeStatus;
            self.updaterSelfUpdateItem = selfUpdateDict;
            [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
            if (selfUpdateDict && shouldNotify) {
                [self postNotification:@"UniXNU Updater 有新版本"
                                  body:[NSString stringWithFormat:@"发现 UniXNU Updater %@，打开更新器即可一键更新。", selfUpdateDict[@"version"] ?: @""]];
            }
        });
    }] resume];
}

- (void)fetchDoctorCompanionUpdateNotify:(BOOL)shouldNotify {
    // 公开 GitHub REST API 探测官方 TongHuaQWQ/UniXNU-Doctor 最新正式 Release，不依赖个人 Fork/PAT。
    // 优先读取 Release body 内联 <!-- unixnu-ota-verify -->，并严格验证 Ed25519 签名。
    NSString *listUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/releases?per_page=10", kDoctorCompanionRepo];
    NSMutableURLRequest *req = [self githubRequest:listUrl method:@"GET" pat:nil];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        if (err || !data || hr.statusCode != 200) {
            NSString *st = [NSString stringWithFormat:@"api-error (http=%ld, err=%@)",
                            (long)hr.statusCode, err ? err.localizedDescription : @"none"];
            dispatch_async(dispatch_get_main_queue(), ^{ self.doctorProbeStatus = st; });
            return;
        }
        BOOL installed = [[NSFileManager defaultManager] fileExistsAtPath:kDoctorInstallPath];
        NSString *localDiskVer = installed ? installedAppBundleVersionString(kDoctorInstallPath) : @"";
        NSDictionary *best = nil;
        id arr = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([arr isKindOfClass:[NSArray class]]) {
            for (NSDictionary *j in arr) {
                if (![j isKindOfClass:[NSDictionary class]]) continue;
                if ([j[@"draft"] boolValue] || [j[@"prerelease"] boolValue]) continue;
                NSString *tag = [j[@"tag_name"] isKindOfClass:[NSString class]] ? j[@"tag_name"] : @"";
                if (tag.length == 0) continue;
                if (installed && isSemVerString(localDiskVer) &&
                    compareSemVer(tag, localDiskVer) != NSOrderedDescending) {
                    continue;
                }
                if (!best || compareSemVer(tag, best[@"tag_name"]) == NSOrderedDescending) best = j;
            }
        }
        NSDictionary *doctorDict = nil;
        NSString *probeStatus = installed
            ? [NSString stringWithFormat:@"up-to-date (current=%@)", localDiskVer.length ? localDiskVer : @"unknown"]
            : @"no-release-yet";
        if (best) {
            NSString *tag = best[@"tag_name"];
            NSString *rawBody = [best[@"body"] isKindOfClass:[NSString class]] ? best[@"body"] : @"";
            NSArray *assets = [best[@"assets"] isKindOfClass:[NSArray class]] ? best[@"assets"] : nil;
            NSString *zipUrl = nil, *shaUrlAsset = nil, *sigUrlAsset = nil;
            NSNumber *zipSize = @0;
            for (NSDictionary *a in assets) {
                NSString *an = [a[@"name"] lowercaseString] ?: @"";
                if ([an hasSuffix:@".zip"]) {
                    zipUrl = a[@"browser_download_url"];
                    zipSize = a[@"size"] ?: @0;
                } else if ([an hasSuffix:@".sha256"]) {
                    shaUrlAsset = a[@"browser_download_url"];
                } else if ([an hasSuffix:@".zip.sig"] || [an hasSuffix:@".sig"]) {
                    sigUrlAsset = a[@"browser_download_url"];
                }
            }
            if (zipUrl.length > 0) {
                NSString *inlineSha = nil, *inlineSig = nil;
                parseInlineReleaseVerify(rawBody, &inlineSha, &inlineSig);
                __block NSString *shaHex = inlineSha;
                __block NSString *sigText = inlineSig ?: @"";
                NSString *verifySource = (inlineSha.length > 0 && inlineSig.length > 0) ? @"inline-body" : @"assets";

                if (!isValidSha256Hex(shaHex) && shaUrlAsset.length > 0) {
                    dispatch_semaphore_t ssem = dispatch_semaphore_create(0);
                    NSURLRequest *sreq = [NSURLRequest requestWithURL:[NSURL URLWithString:shaUrlAsset]
                                                          cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                      timeoutInterval:10.0];
                    [[[NSURLSession sharedSession] dataTaskWithRequest:sreq completionHandler:^(NSData *sd, NSURLResponse *sr, NSError *se) {
                        NSHTTPURLResponse *shr = (NSHTTPURLResponse *)sr;
                        if (!se && sd && shr.statusCode == 200) {
                            NSString *stxt = [[NSString alloc] initWithData:sd encoding:NSUTF8StringEncoding];
                            shaHex = parseFirstSha256HexFromText(stxt);
                        }
                        dispatch_semaphore_signal(ssem);
                    }] resume];
                    dispatch_semaphore_wait(ssem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)));
                }

                if (sigText.length == 0 && sigUrlAsset.length > 0) {
                    dispatch_semaphore_t gsem = dispatch_semaphore_create(0);
                    NSURLRequest *greq = [NSURLRequest requestWithURL:[NSURL URLWithString:sigUrlAsset]
                                                          cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                      timeoutInterval:10.0];
                    [[[NSURLSession sharedSession] dataTaskWithRequest:greq completionHandler:^(NSData *gd, NSURLResponse *gr, NSError *ge) {
                        NSHTTPURLResponse *ghr = (NSHTTPURLResponse *)gr;
                        if (!ge && gd && ghr.statusCode == 200) {
                            NSString *gtxt = [[NSString alloc] initWithData:gd encoding:NSUTF8StringEncoding];
                            sigText = [gtxt stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
                        }
                        dispatch_semaphore_signal(gsem);
                    }] resume];
                    dispatch_semaphore_wait(gsem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)));
                }

                uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
                BOOL needsSig = loadTrustedEd25519PubKey32(edPub, NULL);
                BOOL shaOk = isValidSha256Hex(shaHex);
                BOOL sigOk = !needsSig || (shaOk && verifyEd25519FileSignature(shaHex, sigText, edPub));
                if (shaOk && sigOk) {
                    NSString *cleanBody = stripInlineReleaseVerify(rawBody);
                    NSString *body = cleanBody.length > 0
                        ? cleanBody : @"UniXNU 驱动自检与 AI 驱动补全任务书生成器（19 项深度自检 + 交互硬件实验室）。";
                    NSMutableDictionary *du = [@{
                        @"id": @"unixnu-doctor",
                        @"name": @"UniXNU Doctor（驱动自检与 AI 助手）",
                        @"category": @"app",
                        @"tier": @"recommended",
                        @"version": tag,
                        @"kind": @"app_zip",
                        @"url": zipUrl,
                        @"size_bytes": zipSize,
                        @"sha256": shaHex,
                        @"install_path": kDoctorInstallPath,
                        @"notes": body,
                    } mutableCopy];
                    if (sigText.length > 0) du[@"ed25519_sig"] = sigText;
                    doctorDict = du;
                    probeStatus = [NSString stringWithFormat:@"available (%@, installed=%@, source=%@, sig=ok)",
                                   tag, installed ? localDiskVer : @"no", verifySource];
                } else {
                    probeStatus = [NSString stringWithFormat:@"verify-failed (%@, source=%@, sha=%@, sig=%@)",
                                   tag, verifySource, shaOk ? @"ok" : @"missing/timeout",
                                   sigText.length > 0 ? (sigOk ? @"ok" : @"invalid") : @"missing/timeout"];
                }
            } else {
                probeStatus = [NSString stringWithFormat:@"missing-zip-asset (%@)", tag];
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.doctorProbeStatus = probeStatus;
            self.doctorUpdateItem = doctorDict;
            [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
            if (doctorDict && shouldNotify) {
                [self postNotification:@"UniXNU Doctor 有新版本"
                                  body:[NSString stringWithFormat:@"发现 UniXNU Doctor %@，打开更新器即可一键安装/更新。", doctorDict[@"version"] ?: @""]];
            }
        });
    }] resume];
}

- (NSData *)fetchPublicRepoFileRawOrAPI:(NSString *)repo path:(NSString *)relPath {
    NSString *rawUrl = [NSString stringWithFormat:@"https://raw.githubusercontent.com/%@/main/%@", repo, relPath];
    __block NSData *outData = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLRequest *req = [NSURLRequest requestWithURL:[NSURL URLWithString:rawUrl]
                                         cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                     timeoutInterval:8.0];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        if (!e && d && [(NSHTTPURLResponse *)r statusCode] == 200) outData = d;
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)));
    if (outData.length > 0) return outData;

    // Fallback: api.github.com raw contents endpoint (works even when raw.githubusercontent.com times out)
    NSString *apiUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/contents/%@?ref=main", repo, relPath];
    NSMutableURLRequest *areq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:apiUrl]
                                                        cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                    timeoutInterval:12.0];
    [areq setValue:@"application/vnd.github.raw" forHTTPHeaderField:@"Accept"];
    [areq setValue:@"UniXNUUpdater/0.4" forHTTPHeaderField:@"User-Agent"];
    dispatch_semaphore_t asem = dispatch_semaphore_create(0);
    [[[NSURLSession sharedSession] dataTaskWithRequest:areq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        if (!e && d && [(NSHTTPURLResponse *)r statusCode] == 200) outData = d;
        dispatch_semaphore_signal(asem);
    }] resume];
    dispatch_semaphore_wait(asem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)));
    return outData;
}

- (void)fetchOfficialUserlandChangelog {
    // 官方设备仓的用户态组件清单与个人 Fork/PAT、用户自定义上游无关。
    // 优先 raw.githubusercontent.com，超时自动回退 api.github.com raw contents 并 Ed25519 验签。
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSData *data = [self fetchPublicRepoFileRawOrAPI:kDefaultUpstreamRepo path:@"ota-changelog.json"];
        if (data.length == 0) return;
        BOOL trusted = YES;
        uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
        if (loadTrustedEd25519PubKey32(edPub, NULL)) {
            NSData *sd = [self fetchPublicRepoFileRawOrAPI:kDefaultUpstreamRepo path:@"ota-changelog.json.sig"];
            NSString *sig = sd.length ? [[NSString alloc] initWithData:sd encoding:NSUTF8StringEncoding] : nil;
            trusted = (sig.length > 0 && verifyEd25519ManifestSignature(data, sig, edPub));
        }
        if (!trusted) return;
        NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSArray *ups = ([j isKindOfClass:[NSDictionary class]] && [j[@"userland_updates"] isKindOfClass:[NSArray class]])
            ? j[@"userland_updates"] : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            if ([j isKindOfClass:[NSDictionary class]]) self.officialChangelogJson = j;
            self.officialUserlandUpdates = ups;
            [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
        });
    });
}

- (void)checkGitHubActionsUpdateNotify:(BOOL)shouldNotify {
    NSString *repo = [self ghUserRepo];
    NSString *pat  = loadGitHubPAT();
    NSString *wf   = [self ghWorkflowFile];

    if (repo.length == 0 || pat.length == 0) {
        [self.spinner stopAnimation:nil];
        self.manifest = nil;
        self.updateTitle.stringValue = @"请先配置个人 GitHub 仓库与 PAT";
        self.updateSize.stringValue = @"点击右下角「配置…」填入你的 fork 与 Fine-Grained PAT";
        self.notesLabel.stringValue = @"你的个人仓库会通过 GitHub Actions 自动从小米 CDN 拉取固件并构建专属镜像，不经过任何公开 Release 分发。";
        self.updateButton.title = @"立即更新";
        self.updateButton.enabled = NO;
        self.cloudBuildButton.enabled = NO;
        return;
    }

    self.cloudBuildButton.enabled = YES;
    BOOL patExpired = NO;
    NSString *expWarn = patExpiryWarningString(&patExpired);
    if (expWarn.length > 0) {
        self.progressLabel.textColor = patExpired ? [NSColor systemRedColor] : [NSColor systemOrangeColor];
        self.progressLabel.stringValue = expWarn;
        if (shouldNotify) {
            [self postNotification:@"GitHub PAT 过期提醒" body:expWarn];
        }
    } else {
        self.progressLabel.textColor = [NSColor secondaryLabelColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"正在查询 %@ 的云构建与上游更新日志…", repo];
    }

    [self fetchUpstreamChangelogWithPAT:pat completion:^(NSString *upVer, NSString *upNotes) {
        NSString *runsUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/actions/workflows/%@/runs?per_page=15", repo, wf];
        NSMutableURLRequest *req = [self githubRequest:runsUrl method:@"GET" pat:pat];
        [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
            dispatch_async(dispatch_get_main_queue(), ^{
                if (![self isGitHubChannelSelected]) return;
                if (err || !data || hr.statusCode != 200) {
                    [self.spinner stopAnimation:nil];
                    self.manifest = nil;
                    self.updateTitle.stringValue = (hr.statusCode == 401)
                        ? @"GitHub PAT 无效或已过期"
                        : @"查询个人仓库 Actions 失败";
                    self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · HTTP %ld", repo, (long)hr.statusCode];
                    self.notesLabel.stringValue = (hr.statusCode == 401)
                        ? @"当前 GitHub PAT 已被撤销或已过有效期，请点击右下角「配置…」→「?」重新生成并替换。"
                        : (err ? err.localizedDescription : @"请检查仓库名、工作流文件名及 PAT 的 Actions: Read 权限。");
                    self.updateButton.enabled = NO;
                    self.progressLabel.textColor = [NSColor systemRedColor];
                    self.progressLabel.stringValue = (hr.statusCode == 401)
                        ? @"PAT 认证失败 (HTTP 401)，请续期替换"
                        : @"无法读取 GitHub Actions 记录";
                    return;
                }
                NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                NSArray *runs = [j isKindOfClass:[NSDictionary class]] ? j[@"workflow_runs"] : nil;
                NSDictionary *latestRun = runs.count > 0 ? runs.firstObject : nil;
                NSString *latestRunId = latestRun ? [NSString stringWithFormat:@"%@", latestRun[@"id"]] : @"";
                self.lastSeenLatestRunId = latestRunId;

                // Right after clicking "云端构建", GitHub may take 3-10s before the new Run appears in /runs.
                // Do not snap back to the previous failed Run during this grace window.
                NSTimeInterval sinceDispatch = [NSDate timeIntervalSinceReferenceDate] - self.dispatchedAtTime;
                if (self.dispatchedAtTime > 0 && sinceDispatch < 25.0 &&
                    self.dispatchedPrevRunId.length > 0 && [latestRunId isEqualToString:self.dispatchedPrevRunId]) {
                    [self.spinner stopAnimation:nil];
                    self.updateTitle.stringValue = @"正在启动新的云端构建…";
                    self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · %@", repo, wf];
                    self.notesLabel.stringValue = @"已向 GitHub Actions 发送构建请求，正在等待新任务创建（约 3~10 秒）…";
                    self.updateButton.title = @"启动中…";
                    self.updateButton.enabled = NO;
                    self.progressBar.hidden = NO;
                    self.progressBar.indeterminate = YES;
                    [self.progressBar startAnimation:nil];
                    self.progressLabel.textColor = [NSColor systemOrangeColor];
                    self.progressLabel.stringValue = @"正在等待 GitHub 创建新的构建任务…";
                    [self updateMenuBarSymbol:@"clock" text:@" 启动" detail:@"正在等待 GitHub 创建新构建…"];
                    [self startCloudBuildPolling];
                    return;
                }
                if (latestRunId.length > 0 && ![latestRunId isEqualToString:self.dispatchedPrevRunId]) {
                    self.dispatchedAtTime = 0;
                    self.dispatchedPrevRunId = nil;
                }
                NSDictionary *activeRun = nil;
                NSDictionary *successRun = nil;
                NSMutableArray<NSDictionary *> *okRuns = [NSMutableArray array];
                for (NSDictionary *r in runs) {
                    NSString *st = r[@"status"] ?: @"";
                    NSString *conc = [r[@"conclusion"] isKindOfClass:[NSString class]] ? r[@"conclusion"] : @"";
                    if (!activeRun && ([st isEqualToString:@"queued"] || [st isEqualToString:@"in_progress"] || [st isEqualToString:@"waiting"])) {
                        activeRun = r;
                    }
                    if ([st isEqualToString:@"completed"] && [conc isEqualToString:@"success"]) {
                        if (!successRun) successRun = r;
                        [okRuns addObject:r];
                    }
                }
                self.ghSuccessfulRuns = okRuns;
                self.historyButton.enabled = ([self isGitHubChannelSelected] && okRuns.count > 0);

                // Detect if the newest run failed/cancelled/timed out so the user ALWAYS sees the error!
                BOOL latestFailed = NO;
                if (latestRun && !activeRun) {
                    NSString *lst = latestRun[@"status"] ?: @"";
                    NSString *lconc = [latestRun[@"conclusion"] isKindOfClass:[NSString class]] ? latestRun[@"conclusion"] : @"";
                    if ([lst isEqualToString:@"completed"] && lconc.length > 0 && ![lconc isEqualToString:@"success"]) {
                        latestFailed = YES;
                    }
                }

                if (activeRun && !successRun) {
                    [self.spinner stopAnimation:nil];
                    self.manifest = nil;
                    self.lastFailedRunUrl = nil;
                    self.lastActiveRunId = [NSString stringWithFormat:@"%@", activeRun[@"id"]];
                    NSString *ast = activeRun[@"status"] ?: @"queued";
                    BOOL isQueued = [ast isEqualToString:@"queued"] || [ast isEqualToString:@"waiting"];
                    self.updateTitle.stringValue = isQueued ? @"GitHub 编译机排队等待中…" : @"云端正在构建中…";
                    self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · Run #%@", repo, activeRun[@"run_number"]];
                    [self setNotesMarkdown:(isQueued
                        ? @"当前 GitHub Actions 编译机资源紧张，正在排队等待可用 Runner（通常 1~5 分钟）。可关闭窗口或退出，稍后随时查看进度。"
                        : (upNotes.length ? upNotes : @"GitHub Actions 正在为你构建专属镜像，关闭窗口或退出后可随时重新打开查看进度。"))];
                    self.checkButton.enabled = NO;
                    self.cloudBuildButton.enabled = NO;
                    self.updateButton.title = isQueued ? @"排队中…" : @"构建中…";
                    self.updateButton.enabled = NO;
                    self.progressBar.hidden = NO;
                    self.progressBar.indeterminate = YES;
                    [self.progressBar startAnimation:nil];
                    self.progressLabel.textColor = [NSColor systemOrangeColor];
                    self.progressLabel.stringValue = isQueued
                        ? [NSString stringWithFormat:@"Run #%@ 排队等待 GitHub 编译机分配中（每 15 秒自动刷新）…", activeRun[@"run_number"]]
                        : [NSString stringWithFormat:@"Run #%@ 构建中（每 15 秒自动刷新）…", activeRun[@"run_number"]];
                    [self updateMenuBarSymbol:(isQueued ? @"clock" : @"hammer")
                                         text:(isQueued ? @" 排队" : @"")
                                       detail:[NSString stringWithFormat:@"Run #%@: %@", activeRun[@"run_number"], isQueued ? @"排队等待编译机" : @"构建中"]];
                    [self fetchCloudBuildJobProgressForRun:activeRun repo:repo pat:pat];
                    [self startCloudBuildPolling];
                    return;
                }

                if (latestFailed && !successRun) {
                    [self.spinner stopAnimation:nil];
                    [self stopCloudBuildPolling];
                    self.manifest = nil;
                    self.lastFailedRunUrl = latestRun[@"html_url"];
                    NSString *lconc = latestRun[@"conclusion"] ?: @"failure";
                    self.updateTitle.stringValue = [NSString stringWithFormat:@"云端构建失败 (Run #%@)", latestRun[@"run_number"]];
                    self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · 结果：%@", repo, lconc];
                    self.notesLabel.stringValue = @"正在读取失败步骤详情…（可点击「查看日志」打开 GitHub Actions，或修复后点「云端构建」重试）";
                    self.updateButton.title = @"查看日志";
                    self.updateButton.enabled = (self.lastFailedRunUrl.length > 0);
                    self.progressBar.hidden = YES;
                    self.progressLabel.textColor = [NSColor systemRedColor];
                    self.progressLabel.stringValue = [NSString stringWithFormat:@"Run #%@ 构建失败（%@）", latestRun[@"run_number"], lconc];
                    [self updateMenuBarSymbol:@"exclamationmark.triangle"
                                         text:@""
                                       detail:[NSString stringWithFormat:@"Run #%@ 构建失败 (%@)", latestRun[@"run_number"], lconc]];
                    if (self.lastActiveRunId.length > 0) {
                        self.lastActiveRunId = nil;
                        [self postNotification:@"UniXNU 云端构建失败"
                                          body:[NSString stringWithFormat:@"Run #%@ 失败 (%@)，请打开更新器查看失败步骤。", latestRun[@"run_number"], lconc]];
                    }
                    [self fetchFailedRunDetailsForRun:latestRun repo:repo pat:pat];
                    return;
                }

                if (!successRun) {
                    [self.spinner stopAnimation:nil];
                    [self updateMenuBarBadge:@"" detail:@"状态：暂无可用云构建产物"];
                    self.manifest = nil;
                    self.lastFailedRunUrl = nil;
                    self.updateTitle.stringValue = upVer.length ? [NSString stringWithFormat:@"上游已有新版本 %@", upVer] : @"尚未找到云构建产物";
                    self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · %@", repo, wf];
                    [self setNotesMarkdown:(upNotes.length ? upNotes : @"点击右上角「云端构建」一键同步上游并在你自己的仓库触发构建。")];
                    self.updateButton.title = @"立即更新";
                    self.updateButton.enabled = NO;
                    self.progressBar.hidden = YES;
                    self.progressLabel.textColor = [NSColor secondaryLabelColor];
                    self.progressLabel.stringValue = @"提示：点击「云端构建」可在你的仓库自动拉固件并编译";
                    return;
                }

                self.lastFailedRunUrl = nil;
                if (activeRun) {
                    self.lastActiveRunId = [NSString stringWithFormat:@"%@", activeRun[@"id"]];
                    [self fetchCloudBuildJobProgressForRun:activeRun repo:repo pat:pat];
                    [self startCloudBuildPolling];
                } else {
                    if (self.lastActiveRunId.length > 0) {
                        self.lastActiveRunId = nil;
                        if (latestFailed) {
                            [self postNotification:@"UniXNU 最新云构建失败"
                                              body:[NSString stringWithFormat:@"Run #%@ 失败，仍可安装上一次成功产物。", latestRun[@"run_number"]]];
                        } else {
                            [self postNotification:@"UniXNU 云端构建完成" body:@"你的个人仓库已完成构建，打开更新器即可一键安装。"];
                        }
                    }
                    [self stopCloudBuildPolling];
                    [self updateMenuBarSymbol:(latestFailed ? @"exclamationmark.triangle" : @"gear.badge")
                                         text:@""
                                       detail:(latestFailed ? @"最新构建失败（有旧版可装）" : @"状态：发现可用更新")];
                }

                [self fetchArtifactsForRun:successRun repo:repo pat:pat upVer:upVer upNotes:upNotes activeRun:activeRun notify:shouldNotify];
            });
        }] resume];
    }];
}

- (void)fetchFailedRunDetailsForRun:(NSDictionary *)run repo:(NSString *)repo pat:(NSString *)pat {
    NSNumber *runId = run[@"id"];
    if (!runId) return;
    NSString *jobsUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/actions/runs/%@/jobs", repo, runId];
    NSMutableURLRequest *req = [self githubRequest:jobsUrl method:@"GET" pat:pat];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (err || !data) return;
        NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSArray *jobs = [j isKindOfClass:[NSDictionary class]] ? j[@"jobs"] : nil;
        NSMutableArray<NSString *> *failedItems = [NSMutableArray array];
        BOOL runnerUnavailable = NO;
        for (NSDictionary *job in jobs) {
            NSString *jc = [job[@"conclusion"] isKindOfClass:[NSString class]] ? job[@"conclusion"] : @"";
            if ([jc isEqualToString:@"failure"] || [jc isEqualToString:@"timed_out"] || [jc isEqualToString:@"cancelled"]) {
                NSArray *steps = [job[@"steps"] isKindOfClass:[NSArray class]] ? job[@"steps"] : @[];
                id startedAt = job[@"started_at"];
                BOOL neverAcquiredRunner = (steps.count == 0) || (!startedAt || startedAt == [NSNull null]);
                if (neverAcquiredRunner) {
                    runnerUnavailable = YES;
                    [failedItems addObject:[NSString stringWithFormat:@"• [%@] GitHub 当前没有空闲编译机，排队等待 Runner 超时或被取消（%@）", job[@"name"], jc]];
                    continue;
                }
                NSString *badStep = nil;
                for (NSDictionary *st in steps) {
                    NSString *sc = [st[@"conclusion"] isKindOfClass:[NSString class]] ? st[@"conclusion"] : @"";
                    if ([sc isEqualToString:@"failure"] || [sc isEqualToString:@"timed_out"]) {
                        badStep = st[@"name"];
                        break;
                    }
                }
                if (badStep.length > 0) {
                    [failedItems addObject:[NSString stringWithFormat:@"• [%@] 失败步骤：%@", job[@"name"], badStep]];
                } else {
                    [failedItems addObject:[NSString stringWithFormat:@"• [%@] 结果：%@", job[@"name"], jc]];
                }
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (![self isGitHubChannelSelected]) return;
            if (runnerUnavailable) {
                self.updateTitle.stringValue = [NSString stringWithFormat:@"GitHub 没有空闲编译机 (Run #%@)", run[@"run_number"]];
                self.notesLabel.stringValue = [failedItems componentsJoinedByString:@"\n"];
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = @"GitHub 当前没有空闲编译机，排队等待超时/失败，请稍后点「云端构建」重试";
            } else if (failedItems.count > 0) {
                self.notesLabel.stringValue = [failedItems componentsJoinedByString:@"\n"];
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = [NSString stringWithFormat:@"Run #%@ 失败：%@", run[@"run_number"], failedItems.firstObject];
            }
        });
    }] resume];
}

- (void)fetchCloudBuildJobProgressForRun:(NSDictionary *)run repo:(NSString *)repo pat:(NSString *)pat {
    NSNumber *runId = run[@"id"];
    if (!runId) return;
    NSString *jobsUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/actions/runs/%@/jobs", repo, runId];
    NSMutableURLRequest *req = [self githubRequest:jobsUrl method:@"GET" pat:pat];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (err || !data) return;
        NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSArray *jobs = [j isKindOfClass:[NSDictionary class]] ? j[@"jobs"] : nil;
        if (jobs.count == 0) return;

        NSInteger totalSteps = 0, doneSteps = 0;
        NSString *curJob = nil, *curStep = nil;
        NSString *queuedJob = nil;
        for (NSDictionary *job in jobs) {
            NSString *jst = job[@"status"] ?: @"";
            if ([jst isEqualToString:@"queued"] || [jst isEqualToString:@"waiting"]) {
                if (!queuedJob) queuedJob = job[@"name"];
            }
            NSArray *steps = [job[@"steps"] isKindOfClass:[NSArray class]] ? job[@"steps"] : nil;
            if (steps.count == 0) {
                totalSteps += 1;
                if ([jst isEqualToString:@"completed"]) doneSteps += 1;
                else if (!curJob) curJob = job[@"name"];
                continue;
            }
            for (NSDictionary *st in steps) {
                totalSteps += 1;
                NSString *s = st[@"status"] ?: @"";
                if ([s isEqualToString:@"completed"]) {
                    doneSteps += 1;
                } else if ([s isEqualToString:@"in_progress"] && !curStep) {
                    curJob = job[@"name"];
                    curStep = st[@"name"];
                }
            }
        }
        double pct = totalSteps > 0 ? ((double)doneSteps * 100.0 / (double)totalSteps) : 0.0;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self.busy || ![self isGitHubChannelSelected]) return; // Don't overwrite active download/flash or LAN channel
            self.progressBar.hidden = NO;
            if (queuedJob.length > 0 && curStep.length == 0) {
                self.progressBar.indeterminate = YES;
                [self.progressBar startAnimation:nil];
                self.progressLabel.textColor = [NSColor systemOrangeColor];
                self.progressLabel.stringValue = [NSString stringWithFormat:@"GitHub 编译机不足，[%@] 正在排队等待 Runner 分配…", queuedJob];
                [self updateMenuBarSymbol:@"clock" text:@" 排队" detail:[NSString stringWithFormat:@"排队等待编译机: %@", queuedJob]];
                return;
            }
            if (totalSteps > 0 && doneSteps > 0) {
                [self.progressBar stopAnimation:nil];
                self.progressBar.indeterminate = NO;
                self.progressBar.doubleValue = pct;
            } else {
                self.progressBar.indeterminate = YES;
                [self.progressBar startAnimation:nil];
            }
            NSString *stepDesc = curStep.length ? curStep : (curJob.length ? curJob : @"等待 Runner 分配…");
            if (stepDesc.length > 36) stepDesc = [[stepDesc substringToIndex:35] stringByAppendingString:@"…"];
            self.progressLabel.textColor = [NSColor systemOrangeColor];
            self.progressLabel.stringValue = [NSString stringWithFormat:@"构建中 (%ld/%ld · %.0f%%)：%@",
                                              (long)doneSteps, (long)totalSteps, pct, stepDesc];
            [self updateMenuBarSymbol:@"hammer"
                                 text:[NSString stringWithFormat:@" %.0f%%", pct]
                               detail:[NSString stringWithFormat:@"云构建 (%ld/%ld · %.0f%%): %@", (long)doneSteps, (long)totalSteps, pct, stepDesc]];
        });
    }] resume];
}

- (void)fetchArtifactsForRun:(NSDictionary *)run
                        repo:(NSString *)repo
                         pat:(NSString *)pat
                       upVer:(NSString *)upVer
                     upNotes:(NSString *)upNotes
                   activeRun:(NSDictionary *)activeRun
                      notify:(BOOL)shouldNotify {
    NSNumber *runId = run[@"id"];
    NSString *artUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/actions/runs/%@/artifacts", repo, runId];
    NSMutableURLRequest *req = [self githubRequest:artUrl method:@"GET" pat:pat];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (![self isGitHubChannelSelected]) return;
            [self.spinner stopAnimation:nil];
            if (err || !data) {
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = @"读取 Actions Artifact 列表失败";
                return;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            NSArray *arts = [j isKindOfClass:[NSDictionary class]] ? j[@"artifacts"] : nil;
            NSDictionary *imageArt = nil;
            NSDictionary *kernelMinArt = nil;
            NSDictionary *metalArt = nil;
            NSDictionary *manifestArt = nil;
            for (NSDictionary *a in arts) {
                if ([a[@"expired"] boolValue]) continue;
                NSString *name = [a[@"name"] lowercaseString] ?: @"";
                if ([name containsString:@"ota-manifest"]) {
                    manifestArt = a;
                } else if ([name containsString:@"ota-image"] || [name hasPrefix:@"images-"] || [name isEqualToString:@"artifacts"]) {
                    if (!imageArt) imageArt = a;
                } else if ([name isEqualToString:@"uke-kernel-min"] || [name containsString:@"kernel-min"]) {
                    if (!kernelMinArt) kernelMinArt = a;
                } else if ([name isEqualToString:@"uke-nativemetal-v2"] || [name containsString:@"nativemetal-v2"]) {
                    if (!metalArt) metalArt = a;
                }
            }

            NSString *sha7 = [(run[@"head_sha"] ?: @"") substringToIndex:MIN((NSUInteger)7, [(run[@"head_sha"] ?: @"") length])];
            NSMutableArray<NSDictionary *> *synthUserland = [NSMutableArray array];
            if (metalArt && [metalArt[@"archive_download_url"] isKindOfClass:[NSString class]]) {
                [synthUserland addObject:@{
                    @"name": @"NativeAdrenoMetalV2 驱动包",
                    @"version": [NSString stringWithFormat:@"Run #%@ · %@", run[@"run_number"] ?: @"?", sha7],
                    @"kind": @"bundle_stage",
                    @"requires_auth": @YES,
                    @"url": metalArt[@"archive_download_url"] ?: @"",
                    @"size_bytes": metalArt[@"size_in_bytes"] ?: @0,
                    @"artifact_id": metalArt[@"id"] ?: @0,
                    @"bundle_name": @"NativeAdrenoMetalV2.bundle",
                    @"executable_relpath": @"Contents/MacOS/NativeAdrenoMetalV2",
                    @"notes": @"来自个人仓库 CI 的 Adreno 732 NativeAdrenoMetalV2.bundle。16K 镜像默认从 /System/Library/Extensions/ 加载并受 trustcache 校验，本操作仅执行 SHA-256 与代码签名校验后暂存，供 gpuaddon + trustcache 配套打包使用，不会误覆盖系统目录。",
                }];
            }

            BOOL isKernelMin = NO;
            if (!imageArt && kernelMinArt) {
                imageArt = kernelMinArt;
                isKernelMin = YES;
            }

            if (!imageArt) {
                self.manifest = nil;
                self.updateTitle.stringValue = upVer.length ? [NSString stringWithFormat:@"上游 %@（本地产物已过期）", upVer] : @"构建产物已过期或缺失";
                self.updateSize.stringValue = [NSString stringWithFormat:@"Run #%@ · 可点「云端构建」重新生成", run[@"run_number"]];
                [self setNotesMarkdown:(upNotes.length ? upNotes : @"点击「云端构建」重新触发你的仓库构建新镜像。")];
                self.updateButton.enabled = NO;
                if (synthUserland.count > 0) {
                    [self evaluateUserlandUpdatesFromManifest:@{ @"userland_updates": synthUserland }];
                }
                return;
            }

            NSString *ver = upVer.length ? [NSString stringWithFormat:@"%@ (Run #%@ · %@)", upVer, run[@"run_number"], sha7]
                                         : [NSString stringWithFormat:@"Actions #%@ (%@)", run[@"run_number"], sha7];
            NSString *notes = upNotes.length ? upNotes : (run[@"display_title"] ?: @"来自你个人 GitHub Actions 仓库的最新构建产物。");
            NSMutableDictionary *synthesized = [@{
                @"version": ver,
                @"size_bytes": imageArt[@"size_in_bytes"] ?: @0,
                @"sha256": @"",
                @"url": imageArt[@"archive_download_url"] ?: @"",
                @"filename": isKernelMin ? @"kernel.macho" : @"vendor_boot_ota.img",
                @"partition": isKernelMin ? @"kernel" : @"vendor_boot",
                @"notes": notes,
                @"is_zip": @YES,
                @"is_kernel_min": @(isKernelMin),
                @"requires_auth": @YES,
                @"artifact_id": imageArt[@"id"] ?: @0,
                @"run_id": runId ?: @0,
                @"head_sha": run[@"head_sha"] ?: @"",
            } mutableCopy];
            if (synthUserland.count > 0) {
                synthesized[@"userland_updates"] = synthUserland;
            }

            if (manifestArt) {
                // Download tiny 1 KB ota-manifest.zip to populate exact sha256/version/notes
                [self fetchTinyOtaManifestArtifact:manifestArt pat:pat baseManifest:synthesized activeRun:activeRun notify:shouldNotify];
            } else {
                [self applyManifest:synthesized notify:shouldNotify];
                if (activeRun) {
                    self.progressLabel.textColor = [NSColor systemOrangeColor];
                    self.progressLabel.stringValue = [NSString stringWithFormat:@"新一轮构建 Run #%@ 正在进行中（可先安装当前产物）", activeRun[@"run_number"]];
                }
            }
            self.standaloneUserlandItems = [NSMutableArray array];
            if (!metalArt) {
                [self fetchStandaloneNativeMetalV2ForRepo:repo pat:pat existingUserland:synthUserland];
            }
            [self fetchStandaloneAppleAuthStoreForRepo:repo pat:pat existingUserland:synthUserland];
            [self fetchStandaloneUefiForRepo:repo pat:pat existingUserland:synthUserland];
        });
    }] resume];
}

- (void)fetchWorkflowRuns:(NSString *)repo
                 workflow:(NSString *)workflowFile
                      pat:(NSString *)pat
              successOnly:(BOOL)successOnly
               completion:(void (^)(NSArray *runs))done {
    if (!repo.length || !workflowFile.length) { done(nil); return; }
    NSString *urlStr = [NSString stringWithFormat:
        @"https://api.github.com/repos/%@/actions/workflows/%@/runs?per_page=%lu%@",
        repo, workflowFile, successOnly ? 1UL : 10UL, successOnly ? @"&status=success" : @""];
    NSMutableURLRequest *r = [self githubRequest:urlStr method:@"GET" pat:pat];
    [[[NSURLSession sharedSession] dataTaskWithRequest:r completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        NSArray *runs = nil;
        if (!err && data && hr.statusCode == 200) {
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]] && [j[@"workflow_runs"] isKindOfClass:[NSArray class]]) {
                runs = j[@"workflow_runs"];
            }
        }
        done(runs);
    }] resume];
}

// 后台队列同步取某次 run 的匹配 artifact（仅元数据，不下载）；超时返回 nil。
- (NSDictionary *)synchronousArtifactInRun:(NSNumber *)runId
                                      repo:(NSString *)repo
                                       pat:(NSString *)pat
                                     match:(BOOL (^)(NSString *lowerName))match {
    if (!runId || !repo.length || !match) return nil;
    NSString *artUrl = [NSString stringWithFormat:
        @"https://api.github.com/repos/%@/actions/runs/%@/artifacts", repo, runId];
    NSMutableURLRequest *ar = [self githubRequest:artUrl method:@"GET" pat:pat];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSDictionary *found = nil;
    [[[NSURLSession sharedSession] dataTaskWithRequest:ar completionHandler:^(NSData *ad, NSURLResponse *aresp, NSError *aerr) {
        NSHTTPURLResponse *ahr = (NSHTTPURLResponse *)aresp;
        if (!aerr && ad && ahr.statusCode == 200) {
            NSDictionary *aj = [NSJSONSerialization JSONObjectWithData:ad options:0 error:nil];
            NSArray *arts = [aj isKindOfClass:[NSDictionary class]] ? aj[@"artifacts"] : nil;
            for (NSDictionary *a in arts) {
                if (![a isKindOfClass:[NSDictionary class]] || [a[@"expired"] boolValue]) continue;
                NSString *name = [a[@"name"] lowercaseString] ?: @"";
                if (match(name)) { found = a; break; }
            }
        }
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)));
    if (!found || ![found[@"archive_download_url"] isKindOfClass:[NSString class]]) return nil;
    return found;
}

- (void)fetchStandaloneUefiForRepo:(NSString *)repo
                               pat:(NSString *)pat
                  existingUserland:(NSArray<NSDictionary *> *)existing {
    if (!repo.length) return;
    NSString *wf = @"build-uefi.yml";
    NSString *up = [self ghUpstreamRepo];
    dispatch_group_t grp = dispatch_group_create();
    __block NSArray *personalRuns = nil;
    __block NSArray *upstreamRuns = nil;

    dispatch_group_enter(grp);
    [self fetchWorkflowRuns:repo workflow:wf pat:pat successOnly:NO completion:^(NSArray *runs) {
        personalRuns = runs;
        dispatch_group_leave(grp);
    }];
    if (up.length > 0 && ![up.lowercaseString isEqualToString:repo.lowercaseString]) {
        dispatch_group_enter(grp);
        [self fetchWorkflowRuns:up workflow:wf pat:nil successOnly:YES completion:^(NSArray *runs) {
            upstreamRuns = runs;
            dispatch_group_leave(grp);
        }];
    }

    dispatch_group_notify(grp, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDictionary *latestRun = (personalRuns.count > 0 && [personalRuns[0] isKindOfClass:[NSDictionary class]]) ? personalRuns[0] : nil;
        NSDictionary *latestSuccess = latestSuccessfulRunInArray(personalRuns);
        NSDictionary *upstreamSuccess = (upstreamRuns.count > 0 && [upstreamRuns[0] isKindOfClass:[NSDictionary class]]) ? upstreamRuns[0] : nil;
        NSString *installedId = [[NSUserDefaults standardUserDefaults] stringForKey:@"installedUefiArtifactId"] ?: @"";
        NSDictionary *itemToMerge = nil;

        if (!personalRuns) {
            // 查询失败：仅在本地明确缺记录时提示触发构建
            if (installedId.length == 0) {
                itemToMerge = @{
                    @"id": @"uefi-unified",
                    @"name": @"统一 16K UEFI 固件（8G/12G 自适应）",
                    @"category": @"uefi",
                    @"version": @"本地缺少/未记录",
                    @"kind": @"workflow_dispatch",
                    @"workflow": wf,
                    @"workflow_inputs": @{},
                    @"size_bytes": @0,
                    @"notes": [NSString stringWithFormat:@"无法查询个人 Fork 的 %@ 构建记录，且本地未记录已安装 UEFI。勾选后点「触发构建」会自动同步上游并重新编译。", wf],
                };
            }
        } else {
            NSDictionary *uefiArt = nil;
            if (latestSuccess) {
                uefiArt = [self synchronousArtifactInRun:latestSuccess[@"id"] repo:repo pat:pat match:^BOOL(NSString *name) {
                    return [name isEqualToString:@"uke-uefi"] || [name containsString:@"uefi"] || [name hasPrefix:@"boot-uke"];
                }];
            }
            BOOL hasArt = (uefiArt != nil);
            NSString *artIdStr = hasArt ? [NSString stringWithFormat:@"%@", uefiArt[@"id"] ?: @""] : @"";
            BOOL localMatchesArt = hasArt && installedId.length > 0 && [installedId isEqualToString:artIdStr];
            BOOL failed = workflowRunIsFailure(latestRun);
            BOOL active = workflowRunIsActive(latestRun);
            BOOL upstreamNewer = iso8601Newer(upstreamSuccess[@"created_at"], latestSuccess[@"created_at"]);
            NSString *runInfo = latestRun ? workflowRunLabel(latestRun) : @"无记录";
            NSString *upInfo = upstreamSuccess ? workflowRunLabel(upstreamSuccess) : @"无记录";

            if (hasArt && !localMatchesArt) {
                NSString *headSha = latestSuccess[@"head_sha"] ?: @"";
                NSString *sha7 = headSha.length > 0 ? [headSha substringToIndex:MIN((NSUInteger)7, headSha.length)] : @"";
                NSMutableString *notes = [NSMutableString stringWithString:
                    (kernelSupportsOtaFlash() && kernelSupportsOtaDumpActive())
                        ? @"来自 build-uefi.yml：自动先成对同步活动槽 vendor_boot 至备用槽，再将新 UEFI 写入备用 boot 槽并回读校验，双分区全绿后原子切槽。"
                        : @"来自 build-uefi.yml：下载并校验 ANDROID! UEFI 镜像与 SHA-256 后暂存。"];
                if (failed) [notes appendFormat:@"\n\n最近一次构建失败：%@", runInfo];
                itemToMerge = @{
                    @"id": @"uefi-unified",
                    @"name": @"统一 16K UEFI 固件（8G/12G 自适应）",
                    @"category": @"uefi",
                    @"version": [NSString stringWithFormat:@"UEFI Run #%@ · %@", latestSuccess[@"run_number"] ?: @"?", sha7],
                    @"kind": @"uefi_boot_zip",
                    @"requires_auth": @YES,
                    @"url": uefiArt[@"archive_download_url"] ?: @"",
                    @"size_bytes": uefiArt[@"size_in_bytes"] ?: @0,
                    @"artifact_id": uefiArt[@"id"] ?: @0,
                    @"notes": [notes copy],
                };
            } else if (!active) {
                NSString *reason = nil;
                NSString *ver = nil;
                if (failed) {
                    reason = [NSString stringWithFormat:@"你个人 Fork 的上次构建失败（%@）。", runInfo];
                    ver = @"上次构建失败";
                } else if (installedId.length == 0) {
                    reason = @"本地尚未安装/未记录该 UEFI 固件。";
                    ver = @"本地缺少";
                } else if (upstreamNewer) {
                    reason = [NSString stringWithFormat:@"上游仓库已有更新的成功构建（%@）。", upInfo];
                    ver = @"上游有新构建";
                } else if (!latestSuccess) {
                    reason = @"你的个人 Fork 尚未有成功的 UEFI 构建。";
                    ver = @"尚未成功构建";
                } else if (!hasArt) {
                    reason = [NSString stringWithFormat:@"最近一次成功构建（%@）的产物已过期或缺失。", workflowRunLabel(latestSuccess)];
                    ver = @"构建产物已过期";
                }
                if (reason) {
                    itemToMerge = @{
                        @"id": @"uefi-unified",
                        @"name": @"统一 16K UEFI 固件（8G/12G 自适应）",
                        @"category": @"uefi",
                        @"version": ver,
                        @"kind": @"workflow_dispatch",
                        @"workflow": wf,
                        @"workflow_inputs": @{},
                        @"size_bytes": @0,
                        @"notes": [NSString stringWithFormat:@"%@\n\n最近一次构建：%@\n\n勾选后点「触发构建」会自动同步上游并重新运行 %@；完成后再次点「检查更新」即可安装。", reason, runInfo, wf],
                    };
                }
            }
        }
        if (itemToMerge) {
            NSDictionary *item = itemToMerge;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self mergeStandaloneUserlandItem:item baseUserland:existing];
            });
        }
    });
}

- (void)mergeStandaloneUserlandItem:(NSDictionary *)item baseUserland:(NSArray<NSDictionary *> *)existing {
    if (!item || ![self isGitHubChannelSelected]) return;
    if (!self.standaloneUserlandItems) self.standaloneUserlandItems = [NSMutableArray array];
    NSString *newId = item[@"id"] ?: item[@"name"] ?: @"";
    for (NSUInteger i = 0; i < self.standaloneUserlandItems.count; i++) {
        NSString *oldId = self.standaloneUserlandItems[i][@"id"] ?: self.standaloneUserlandItems[i][@"name"] ?: @"";
        if (newId.length > 0 && [oldId isEqualToString:newId]) {
            [self.standaloneUserlandItems removeObjectAtIndex:i];
            break;
        }
    }
    [self.standaloneUserlandItems addObject:item];
    [self evaluateUserlandUpdatesFromManifest:@{ @"userland_updates": existing ?: @[] }];
}

- (void)fetchStandaloneAppleAuthStoreForRepo:(NSString *)repo
                                         pat:(NSString *)pat
                            existingUserland:(NSArray<NSDictionary *> *)existing {
    if (!repo.length) return;
    NSString *wf = @"build-apple-auth-store.yml";
    NSString *up = [self ghUpstreamRepo];
    dispatch_group_t grp = dispatch_group_create();
    __block NSArray *personalRuns = nil;
    __block NSArray *upstreamRuns = nil;

    dispatch_group_enter(grp);
    [self fetchWorkflowRuns:repo workflow:wf pat:pat successOnly:NO completion:^(NSArray *runs) {
        personalRuns = runs;
        dispatch_group_leave(grp);
    }];
    if (up.length > 0 && ![up.lowercaseString isEqualToString:repo.lowercaseString]) {
        dispatch_group_enter(grp);
        [self fetchWorkflowRuns:up workflow:wf pat:nil successOnly:YES completion:^(NSArray *runs) {
            upstreamRuns = runs;
            dispatch_group_leave(grp);
        }];
    }

    dispatch_group_notify(grp, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        BOOL dylibPresent = [fm fileExistsAtPath:@"/Library/Application Support/UniXNU/AppleAuthStore/libunixnu_apple_auth_store.dylib"];
        BOOL daemonPresent = [fm fileExistsAtPath:@"/usr/local/bin/unixnu-anisetted"];
        BOOL sapdPresent = [fm fileExistsAtPath:@"/usr/local/bin/unixnu-sapd"];
        BOOL nacdPresent = [fm fileExistsAtPath:@"/usr/local/bin/unixnu-nacd"];
        BOOL allPresent = dylibPresent && daemonPresent && sapdPresent && nacdPresent;
        NSString *installedArtId = [[NSUserDefaults standardUserDefaults] stringForKey:@"installedAuthStoreArtifactId"] ?: @"";
        NSString *authMissingDetail = [NSString stringWithFormat:@"dylib=%@ anisetted=%@ sapd=%@ nacd=%@",
                                       dylibPresent ? @"有" : @"缺", daemonPresent ? @"有" : @"缺",
                                       sapdPresent ? @"有" : @"缺", nacdPresent ? @"有" : @"缺"];

        NSDictionary *latestRun = (personalRuns.count > 0 && [personalRuns[0] isKindOfClass:[NSDictionary class]]) ? personalRuns[0] : nil;
        NSDictionary *latestSuccess = latestSuccessfulRunInArray(personalRuns);
        NSDictionary *upstreamSuccess = (upstreamRuns.count > 0 && [upstreamRuns[0] isKindOfClass:[NSDictionary class]]) ? upstreamRuns[0] : nil;
        NSDictionary *itemToMerge = nil;
        BOOL failed = workflowRunIsFailure(latestRun);
        BOOL active = workflowRunIsActive(latestRun);
        NSString *runInfo = latestRun ? workflowRunLabel(latestRun) : @"无记录";
        NSString *upInfo = upstreamSuccess ? workflowRunLabel(upstreamSuccess) : @"无记录";

        // 用户把 build-apple-auth-store.yml 的输入放在 workflow_inputs 里
        NSDictionary *wfInputs = @{ @"platform": @"macos", @"pagesize": @"16384" };

        if (!personalRuns) {
            if (!allPresent) {
                itemToMerge = @{
                    @"id": @"apple-auth-store",
                    @"name": @"AppleAuthStore 认证组件（Apple ID / App Store / iCloud）",
                    @"category": @"sep",
                    @"version": @"本地缺少组件",
                    @"kind": @"workflow_dispatch",
                    @"workflow": wf,
                    @"workflow_inputs": wfInputs,
                    @"size_bytes": @0,
                    @"notes": [NSString stringWithFormat:@"本地缺少 AppleAuthStore 组件（%@），且无法查询个人 Fork 的 %@ 构建记录。勾选后点「触发构建」会自动同步上游并重新编译。", authMissingDetail, wf],
                };
            }
        } else {
            NSDictionary *authArt = nil;
            if (latestSuccess) {
                authArt = [self synchronousArtifactInRun:latestSuccess[@"id"] repo:repo pat:pat match:^BOOL(NSString *name) {
                    return [name isEqualToString:@"uke-apple-auth-store"] || [name containsString:@"apple-auth-store"];
                }];
            }
            BOOL hasArt = (authArt != nil);
            NSString *artIdStr = hasArt ? [NSString stringWithFormat:@"%@", authArt[@"id"] ?: @""] : @"";
            BOOL sameArtAlreadyInstalled = hasArt && installedArtId.length > 0 && [installedArtId isEqualToString:artIdStr];
            BOOL localMatchesArt = sameArtAlreadyInstalled && allPresent;
            BOOL staleThreePieceArt = sameArtAlreadyInstalled && !allPresent;
            BOOL upstreamNewer = iso8601Newer(upstreamSuccess[@"created_at"], latestSuccess[@"created_at"]);

            if (hasArt && !localMatchesArt && !staleThreePieceArt) {
                NSString *headSha = latestSuccess[@"head_sha"] ?: @"";
                NSString *sha7 = headSha.length > 0 ? [headSha substringToIndex:MIN((NSUInteger)7, headSha.length)] : @"";
                NSMutableString *notes = [NSMutableString stringWithString:
                    (kernelSupportsOtaFlash() && kernelSupportsOtaDumpActive())
                        ? @"来自 build-apple-auth-store.yml：持久化安装至 Data 卷、自动清理互斥旧服务、写入 trust-registry.json 并在关闭演练模式时同步重合成 vendor_boot TrustCache。"
                        : @"来自 build-apple-auth-store.yml：持久化安装至 Data 卷并写入 trust-registry.json（待后续内核/GPU 方案 A 封装时自动合成 TrustCache）。"];
                if (!allPresent) [notes appendFormat:@"\n\n本地当前状态：%@", authMissingDetail];
                else if (installedArtId.length == 0) [notes appendString:@"\n\n本地已安装，但无法确认对应的构建产物（旧版本安装）。"];
                else [notes appendFormat:@"\n\n本地已安装（Artifact %@），与最新成功构建不一致。", installedArtId];
                if (failed) [notes appendFormat:@"\n\n最近一次构建失败：%@", runInfo];
                itemToMerge = @{
                    @"id": @"apple-auth-store",
                    @"name": @"AppleAuthStore 认证组件",
                    @"category": @"sep",
                    @"version": [NSString stringWithFormat:@"Auth Run #%@ · %@", latestSuccess[@"run_number"] ?: @"?", sha7],
                    @"kind": @"auth_store_zip",
                    @"requires_auth": @YES,
                    @"url": authArt[@"archive_download_url"] ?: @"",
                    @"size_bytes": authArt[@"size_in_bytes"] ?: @0,
                    @"artifact_id": authArt[@"id"] ?: @0,
                    @"install_path": @"/usr/local/bin/unixnu-anisetted",
                    @"notes": [notes copy],
                };
            } else if (!active) {
                NSString *reason = nil;
                NSString *ver = nil;
                if (failed) {
                    reason = [NSString stringWithFormat:@"你个人 Fork 的上次构建失败（%@），因此没有收到 AppleAuthStore 更新。", runInfo];
                    ver = @"上次构建失败";
                } else if (staleThreePieceArt) {
                    reason = [NSString stringWithFormat:@"当前最新构建产物（Artifact %@）已安装，但属于旧 3 件套（缺少 unixnu-nacd，当前：%@），需要重新触发云端构建编译新版 4 件套。", artIdStr, authMissingDetail];
                    ver = @"需重编 4 件套";
                } else if (!allPresent) {
                    reason = [NSString stringWithFormat:@"本地 AppleAuthStore 文件不完整（%@）。", authMissingDetail];
                    ver = @"本地缺少组件";
                } else if (upstreamNewer) {
                    reason = [NSString stringWithFormat:@"上游仓库已有更新的成功构建（%@）。", upInfo];
                    ver = @"上游有新构建";
                } else if (!latestSuccess) {
                    reason = [NSString stringWithFormat:@"你的个人 Fork 尚未成功运行过 %@。", wf];
                    ver = @"尚未成功构建";
                } else if (!hasArt) {
                    reason = [NSString stringWithFormat:@"最近一次成功构建（%@）的产物已过期或缺失。", workflowRunLabel(latestSuccess)];
                    ver = @"构建产物已过期";
                }
                if (reason) {
                    itemToMerge = @{
                        @"id": @"apple-auth-store",
                        @"name": @"AppleAuthStore 认证组件（Apple ID / App Store / iCloud）",
                        @"category": @"sep",
                        @"version": ver,
                        @"kind": @"workflow_dispatch",
                        @"workflow": wf,
                        @"workflow_inputs": wfInputs,
                        @"size_bytes": @0,
                        @"notes": [NSString stringWithFormat:@"%@\n\n本地状态：%@\n\n最近一次构建：%@\n\n勾选后点「触发构建」会自动同步上游并重新运行 %@；完成后再次点「检查更新」即可安装。", reason, authMissingDetail, runInfo, wf],
                    };
                }
            }
        }
        if (itemToMerge) {
            NSDictionary *item = itemToMerge;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self mergeStandaloneUserlandItem:item baseUserland:existing];
            });
        }
    });
}

- (void)fetchStandaloneNativeMetalV2ForRepo:(NSString *)repo
                                        pat:(NSString *)pat
                           existingUserland:(NSArray<NSDictionary *> *)existing {
    if (!repo.length) return;
    NSString *wf = @"build-nativemetal-v2.yml";
    NSString *up = [self ghUpstreamRepo];
    dispatch_group_t grp = dispatch_group_create();
    __block NSArray *personalRuns = nil;
    __block NSArray *upstreamRuns = nil;

    dispatch_group_enter(grp);
    [self fetchWorkflowRuns:repo workflow:wf pat:pat successOnly:NO completion:^(NSArray *runs) {
        personalRuns = runs;
        dispatch_group_leave(grp);
    }];
    if (up.length > 0 && ![up.lowercaseString isEqualToString:repo.lowercaseString]) {
        dispatch_group_enter(grp);
        [self fetchWorkflowRuns:up workflow:wf pat:nil successOnly:YES completion:^(NSArray *runs) {
            upstreamRuns = runs;
            dispatch_group_leave(grp);
        }];
    }

    dispatch_group_notify(grp, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *bundleName = @"NativeAdrenoMetalV2.bundle";
        NSString *execRel = @"Contents/MacOS/NativeAdrenoMetalV2";
        BOOL systemPresent = (activeSystemMetalV2ExecPath(execRel) != nil);
        NSString *stagedExec = [[userStageDir() stringByAppendingPathComponent:bundleName] stringByAppendingPathComponent:execRel];
        BOOL bundlePresent = [[NSFileManager defaultManager] fileExistsAtPath:stagedExec];
        BOOL localPresent = systemPresent || bundlePresent;
        NSString *stagedId = [[NSUserDefaults standardUserDefaults] stringForKey:@"stagedMetalV2ArtifactId"] ?: @"";

        NSDictionary *latestRun = (personalRuns.count > 0 && [personalRuns[0] isKindOfClass:[NSDictionary class]]) ? personalRuns[0] : nil;
        NSDictionary *latestSuccess = latestSuccessfulRunInArray(personalRuns);
        NSDictionary *upstreamSuccess = (upstreamRuns.count > 0 && [upstreamRuns[0] isKindOfClass:[NSDictionary class]]) ? upstreamRuns[0] : nil;
        NSDictionary *itemToMerge = nil;
        BOOL failed = workflowRunIsFailure(latestRun);
        BOOL active = workflowRunIsActive(latestRun);
        NSString *runInfo = latestRun ? workflowRunLabel(latestRun) : @"无记录";
        NSString *upInfo = upstreamSuccess ? workflowRunLabel(upstreamSuccess) : @"无记录";

        if (!personalRuns) {
            if (!localPresent) {
                itemToMerge = @{
                    @"id": @"nativemetal-v2",
                    @"name": @"NativeAdrenoMetalV2 GPU 驱动",
                    @"category": @"gpu",
                    @"version": @"本地缺少驱动",
                    @"kind": @"workflow_dispatch",
                    @"workflow": wf,
                    @"workflow_inputs": @{},
                    @"size_bytes": @0,
                    @"notes": [NSString stringWithFormat:@"本地未找到 NativeAdrenoMetalV2.bundle，且无法查询个人 Fork 的 %@ 构建记录。勾选后点「触发构建」会自动编译最新 Adreno 732 Metal 驱动。", wf],
                };
            }
        } else {
            NSDictionary *metalArt = nil;
            if (latestSuccess) {
                metalArt = [self synchronousArtifactInRun:latestSuccess[@"id"] repo:repo pat:pat match:^BOOL(NSString *name) {
                    return [name isEqualToString:@"uke-nativemetal-v2"] || [name containsString:@"nativemetal-v2"];
                }];
            }
            BOOL hasArt = (metalArt != nil);
            NSString *artIdStr = hasArt ? [NSString stringWithFormat:@"%@", metalArt[@"id"] ?: @""] : @"";
            BOOL localMatchesArt = hasArt && localPresent && stagedId.length > 0 && [stagedId isEqualToString:artIdStr];
            BOOL upstreamNewer = iso8601Newer(upstreamSuccess[@"created_at"], latestSuccess[@"created_at"]);

            if (hasArt && !localMatchesArt) {
                NSString *headSha = latestSuccess[@"head_sha"] ?: @"";
                NSString *sha7 = headSha.length > 0 ? [headSha substringToIndex:MIN((NSUInteger)7, headSha.length)] : @"";
                NSMutableString *notes = [NSMutableString stringWithString:
                    (kernelSupportsOtaFlash() && kernelSupportsOtaDumpActive())
                        ? @"来自独立工作流 build-nativemetal-v2.yml。关闭演练模式后将自动走方案 A：就地替换 vendor_boot 中的 gpuaddon 并按持久化 trust-registry.json 重合成 trustcache，写入备用槽重启生效（无需重编内核）。"
                        : @"来自独立工作流 build-nativemetal-v2.yml，当前内核将仅校验并暂存，供后续打包使用。"];
                if (!localPresent) [notes appendString:@"\n\n本地当前未检测到 NativeAdrenoMetalV2.bundle。"];
                else if (stagedId.length == 0) [notes appendString:@"\n\n本地已有驱动，但无法确认对应的构建产物（旧版本安装）。"];
                else [notes appendFormat:@"\n\n本地已安装（Artifact %@），与最新成功构建不一致。", stagedId];
                if (failed) [notes appendFormat:@"\n\n最近一次构建失败：%@", runInfo];
                itemToMerge = @{
                    @"id": @"nativemetal-v2",
                    @"name": @"NativeAdrenoMetalV2 驱动包",
                    @"version": [NSString stringWithFormat:@"GPU Run #%@ · %@", latestSuccess[@"run_number"] ?: @"?", sha7],
                    @"kind": @"bundle_stage",
                    @"requires_auth": @YES,
                    @"url": metalArt[@"archive_download_url"] ?: @"",
                    @"size_bytes": metalArt[@"size_in_bytes"] ?: @0,
                    @"artifact_id": metalArt[@"id"] ?: @0,
                    @"bundle_name": bundleName,
                    @"executable_relpath": execRel,
                    @"notes": [notes copy],
                };
            } else if (!active) {
                NSString *reason = nil;
                NSString *ver = nil;
                if (failed) {
                    reason = [NSString stringWithFormat:@"你个人 Fork 的上次构建失败（%@）。", runInfo];
                    ver = @"上次构建失败";
                } else if (!localPresent) {
                    reason = @"本地未找到 NativeAdrenoMetalV2.bundle。";
                    ver = @"本地缺少驱动";
                } else if (upstreamNewer) {
                    reason = [NSString stringWithFormat:@"上游仓库已有更新的成功构建（%@）。", upInfo];
                    ver = @"上游有新构建";
                } else if (!latestSuccess) {
                    reason = [NSString stringWithFormat:@"你的个人 Fork 尚未成功运行过 %@。", wf];
                    ver = @"尚未成功构建";
                } else if (!hasArt) {
                    reason = [NSString stringWithFormat:@"最近一次成功构建（%@）的产物已过期或缺失。", workflowRunLabel(latestSuccess)];
                    ver = @"构建产物已过期";
                }
                if (reason) {
                    itemToMerge = @{
                        @"id": @"nativemetal-v2",
                        @"name": @"NativeAdrenoMetalV2 GPU 驱动",
                        @"category": @"gpu",
                        @"version": ver,
                        @"kind": @"workflow_dispatch",
                        @"workflow": wf,
                        @"workflow_inputs": @{},
                        @"size_bytes": @0,
                        @"notes": [NSString stringWithFormat:@"%@\n\n最近一次构建：%@\n\n勾选后点「触发构建」会自动编译最新 Adreno 732 Metal 驱动，完成后点「检查更新」即可安装。", reason, runInfo],
                    };
                }
            }
        }
        if (itemToMerge) {
            NSDictionary *item = itemToMerge;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self mergeStandaloneUserlandItem:item baseUserland:existing];
            });
        }
    });
}
- (void)fetchTinyOtaManifestArtifact:(NSDictionary *)manifestArt
                                 pat:(NSString *)pat
                        baseManifest:(NSMutableDictionary *)base
                           activeRun:(NSDictionary *)activeRun
                              notify:(BOOL)shouldNotify {
    NSString *urlStr = manifestArt[@"archive_download_url"];
    if (!urlStr.length) {
        [self applyManifest:base notify:shouldNotify];
        return;
    }
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 15.0;
    NSURLSession *s = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:nil];
    NSMutableURLRequest *req = [self githubRequest:urlStr method:@"GET" pat:pat];
    [[s dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        [s finishTasksAndInvalidate];
        NSMutableDictionary *merged = [base mutableCopy];
        if (!err && data.length > 0) {
            NSString *tmpDir = [userStageDir() stringByAppendingPathComponent:
                                [NSString stringWithFormat:@"manifest-%@", [[NSUUID UUID] UUIDString]]];
            NSString *zipPath = [tmpDir stringByAppendingPathComponent:@"m.zip"];
            NSString *unDir = [tmpDir stringByAppendingPathComponent:@"u"];
            [[NSFileManager defaultManager] createDirectoryAtPath:tmpDir
                                      withIntermediateDirectories:YES
                                                       attributes:@{NSFilePosixPermissions: @(0700)}
                                                            error:nil];
            [data writeToFile:zipPath atomically:YES];
            if (runUnzip(zipPath, unDir)) {
                NSString *mf = findFileRecursive(unDir, ^BOOL(NSString *name) {
                    return [name isEqualToString:@"ota-manifest.json"];
                });
                if (mf) {
                    NSData *md = [NSData dataWithContentsOfFile:mf];
                    NSDictionary *mj = md ? [NSJSONSerialization JSONObjectWithData:md options:0 error:nil] : nil;
                    if ([mj isKindOfClass:[NSDictionary class]]) {
                        for (NSString *k in @[@"version", @"sha256", @"notes", @"filename", @"partition", @"size_bytes"]) {
                            if (mj[k]) merged[k] = mj[k];
                        }
                    }
                }
            }
            [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyManifest:merged notify:shouldNotify];
            if (activeRun) {
                self.progressLabel.textColor = [NSColor systemOrangeColor];
                self.progressLabel.stringValue = [NSString stringWithFormat:@"☁️ 新一轮构建 Run #%@ 正在进行中（可先安装当前产物）", activeRun[@"run_number"]];
            }
        });
    }] resume];
}

// ── One-Click Cloud Sync + Trigger GitHub Actions Build ─────────────────────

- (IBAction)triggerCloudBuild:(id)sender {
    if ([self isLocalBuildChannelSelected]) {
        if (self.localBuildLogPath.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:self.localBuildLogPath]) {
            [[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:self.localBuildLogPath]];
        } else {
            [self openLocalBuildConfig:sender];
        }
        return;
    }
    if (self.busy) return;
    NSString *repo = [self ghUserRepo];
    NSString *up   = [self ghUpstreamRepo];
    NSString *wf   = [self ghWorkflowFile];
    NSString *pat  = loadGitHubPAT();
    if (repo.length == 0 || pat.length == 0) {
        [self openGitHubConfig:nil];
        return;
    }

    self.cloudBuildButton.enabled = NO;
    [self.spinner startAnimation:nil];
    self.progressLabel.textColor = [NSColor systemOrangeColor];
    self.progressLabel.stringValue = @"正在同步上游并触发个人仓库云构建…";

    void (^dispatchBuild)(void) = ^{
        NSString *dispUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/actions/workflows/%@/dispatches", repo, wf];
        NSMutableURLRequest *req = [self githubRequest:dispUrl method:@"POST" pat:pat];
        [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

        NSString *ramSku = [self effectiveRamSkuForDispatch];
        NSDictionary *inputs = @{};
        if ([wf isEqualToString:@"build-kernel-min.yml"] || [wf isEqualToString:@"build-kernel-linux.yml"]) {
            inputs = @{
                @"defconfig": @"uke-macos_defconfig",
                @"core_repository": @"TongHuaQWQ/UniXNU",
                @"core_ref": @"macos",
                @"skip_prelink": @"false",
                @"ram_sku": ramSku,
            };
        } else if ([wf isEqualToString:@"package.yml"]) {
            inputs = @{ @"os": @"macos-27.3-uke" };
        }
        NSDictionary *body = @{ @"ref": @"main", @"inputs": inputs };
        req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

        [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self.spinner stopAnimation:nil];
                self.cloudBuildButton.enabled = YES;
                if (!err && (hr.statusCode == 204 || hr.statusCode == 200)) {
                    self.lastFailedRunUrl = nil;
                    self.manifest = nil;
                    self.dispatchedAtTime = [NSDate timeIntervalSinceReferenceDate];
                    self.dispatchedPrevRunId = self.lastSeenLatestRunId ?: @"";
                    self.checkButton.enabled = NO;
                    self.cloudBuildButton.enabled = NO;
                    self.updateTitle.stringValue = @"正在启动新的云端构建…";
                    self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · %@", repo, wf];
                    [self setNotesMarkdown:@"已成功触发个人仓库 GitHub Actions 构建，正在后台静默跟踪进度（构建期间无需重复检查更新）…"];
                    self.updateButton.title = @"启动中…";
                    self.updateButton.enabled = NO;
                    self.progressBar.hidden = NO;
                    self.progressBar.indeterminate = YES;
                    [self.progressBar startAnimation:nil];
                    self.progressLabel.textColor = [NSColor systemOrangeColor];
                    self.progressLabel.stringValue = [NSString stringWithFormat:@"已触发云端构建 (RAM: %@)，正在等待 GitHub 创建新任务…", [ramSku uppercaseString]];
                    [self updateMenuBarSymbol:@"clock" text:@" 启动" detail:@"已触发云构建，等待创建任务…"];
                    [self postNotification:@"UniXNU 云构建已启动"
                                      body:[NSString stringWithFormat:@"已在 %@ 触发 %@", repo, wf]];
                    [self startCloudBuildPolling];
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        if (!self.busy && [self isGitHubChannelSelected]) {
                            [self pollCloudBuild];
                        }
                    });
                } else {
                    self.checkButton.enabled = YES;
                    self.cloudBuildButton.enabled = YES;
                    self.progressLabel.textColor = [NSColor systemRedColor];
                    self.progressLabel.stringValue = (hr.statusCode == 403)
                        ? @"触发失败 (HTTP 403)：请给 PAT 勾选 Actions: Read and write 权限"
                        : [NSString stringWithFormat:@"触发云构建失败 (HTTP %ld)", (long)hr.statusCode];
                }
            });
        }] resume];
    };

    if (![repo.lowercaseString isEqualToString:up.lowercaseString]) {
        // Best-effort fork sync before dispatching workflow
        NSString *syncUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/merge-upstream", repo];
        NSMutableURLRequest *sreq = [self githubRequest:syncUrl method:@"POST" pat:pat];
        [sreq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        sreq.HTTPBody = [@"{\"branch\":\"main\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [[[NSURLSession sharedSession] dataTaskWithRequest:sreq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            dispatchBuild();
        }] resume];
    } else {
        dispatchBuild();
    }
}

- (void)startCloudBuildPolling {
    if (self.cloudBuildPollTimer) return;
    self.cloudBuildPollTimer = [NSTimer scheduledTimerWithTimeInterval:15.0
                                                                target:self
                                                              selector:@selector(pollCloudBuild)
                                                              userInfo:nil
                                                               repeats:YES];
}

- (void)stopCloudBuildPolling {
    [self.cloudBuildPollTimer invalidate];
    self.cloudBuildPollTimer = nil;
    if (!self.busy && !self.readyToReboot) {
        self.checkButton.enabled = YES;
        self.cloudBuildButton.enabled = YES;
    }
}

- (void)pollCloudBuild {
    if (self.busy || ![self isGitHubChannelSelected]) return;
    NSString *repo = [self ghUserRepo];
    NSString *pat  = loadGitHubPAT();
    NSString *wf   = [self ghWorkflowFile];
    if (!repo.length || !pat.length) return;
    NSString *runsUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/actions/workflows/%@/runs?per_page=5", repo, wf];
    NSMutableURLRequest *req = [self githubRequest:runsUrl method:@"GET" pat:pat];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
        if (err || !data || hr.statusCode != 200) return;
        NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSArray *runs = [j isKindOfClass:[NSDictionary class]] ? j[@"workflow_runs"] : nil;
        NSDictionary *latestRun = runs.count > 0 ? runs.firstObject : nil;
        NSString *latestId = latestRun ? [NSString stringWithFormat:@"%@", latestRun[@"id"]] : @"";
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self.busy || ![self isGitHubChannelSelected]) return;
            NSTimeInterval sinceDispatch = [NSDate timeIntervalSinceReferenceDate] - self.dispatchedAtTime;
            if (self.dispatchedAtTime > 0 && sinceDispatch < 25.0 &&
                self.dispatchedPrevRunId.length > 0 && [latestId isEqualToString:self.dispatchedPrevRunId]) {
                return; // Still waiting for GitHub to create the newly dispatched run
            }
            if (latestId.length > 0 && ![latestId isEqualToString:self.dispatchedPrevRunId]) {
                self.dispatchedAtTime = 0;
                self.dispatchedPrevRunId = nil;
            }
            NSString *st = latestRun[@"status"] ?: @"";
            if ([st isEqualToString:@"queued"] || [st isEqualToString:@"in_progress"] || [st isEqualToString:@"waiting"]) {
                self.lastActiveRunId = latestId;
                self.lastSeenLatestRunId = latestId;
                self.checkButton.enabled = NO;
                self.cloudBuildButton.enabled = NO;
                BOOL isQ = [st isEqualToString:@"queued"] || [st isEqualToString:@"waiting"];
                self.updateTitle.stringValue = isQ ? @"GitHub 编译机排队等待中…" : @"云端正在构建中…";
                self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · Run #%@", repo, latestRun[@"run_number"]];
                self.updateButton.title = isQ ? @"排队中…" : @"构建中…";
                self.updateButton.enabled = NO;
                [self fetchCloudBuildJobProgressForRun:latestRun repo:repo pat:pat];
            } else {
                // Build finished (success or failure) -> stop quiet poll & refresh full manifest once!
                [self stopCloudBuildPolling];
                [self checkGitHubActionsUpdateNotify:YES];
            }
        });
    }] resume];
}

// ── Common Manifest Application & Update Check ──────────────────────────────

- (void)applyManifest:(NSDictionary *)json notify:(BOOL)shouldNotify {
    self.manifest = json;
    [self evaluateUserlandUpdatesFromManifest:json];
    NSString *urlStr = [json[@"url"] isKindOfClass:[NSString class]] ? json[@"url"] : @"";
    if (urlStr.length == 0) {
        self.progressBar.hidden = YES;
        self.updateButton.title = @"已是最新";
        self.updateButton.enabled = NO;
        if (self.pendingUserlandUpdates.count > 0) {
            self.updateTitle.stringValue = @"系统镜像已是最新";
            self.updateSize.stringValue = @"下方有可用的组件 / GPU 驱动更新";
            [self setNotesMarkdown:(json[@"notes"] ?: @"当前仅推送组件更新，请在下方「其他可用更新」卡片中操作。")];
            self.progressLabel.textColor = [NSColor systemBlueColor];
            self.progressLabel.stringValue = [NSString stringWithFormat:@"发现 %lu 项可用组件更新", (unsigned long)self.pendingUserlandUpdates.count];
        } else {
            self.updateTitle.stringValue = @"你的 UniXNU 已是最新";
            self.updateSize.stringValue = @"系统镜像与组件均已是最新";
            [self setNotesMarkdown:(json[@"notes"] ?: @"未检测到新的系统镜像或组件更新。")];
            self.progressLabel.textColor = [NSColor systemGreenColor];
            self.progressLabel.stringValue = @"✓ 已是最新版本";
        }
        return;
    }
    NSString *ver = json[@"version"] ?: @"OTA";
    double mb = [json[@"size_bytes"] doubleValue] / 1048576.0;
    NSString *sha = [json[@"sha256"] lowercaseString] ?: @"";
    NSString *shortSha = sha.length >= 16 ? [sha substringToIndex:16] : sha;
    NSString *lastSha = [[[NSUserDefaults standardUserDefaults] stringForKey:@"lastFlashedSha256"] lowercaseString] ?: @"";
    NSString *lastRun = [[NSUserDefaults standardUserDefaults] stringForKey:@"lastFlashedRunId"] ?: @"";
    NSString *curRun  = json[@"run_id"] ? [NSString stringWithFormat:@"%@", json[@"run_id"]] : @"";

    BOOL isRollback = self.forceRollbackSelection;
    self.forceRollbackSelection = NO;
    BOOL alreadyInstalled = !isRollback && (
                            (sha.length == 64 && [sha isEqualToString:lastSha]) ||
                            (curRun.length > 0 && ![curRun isEqualToString:@"0"] && [curRun isEqualToString:lastRun]));
    if (alreadyInstalled) {
        if (self.readyToReboot) {
            self.updateTitle.stringValue = [NSString stringWithFormat:@"UniXNU %@ 已就绪", ver];
            self.updateSize.stringValue = @"已写入备用槽位并切换启动槽，重启后生效";
            [self setNotesMarkdown:(json[@"notes"] ?: @"更新已完成写入与核验，请立即重新启动以进入新版本。")];
            self.progressBar.hidden = YES;
            self.progressLabel.textColor = [NSColor systemGreenColor];
            self.progressLabel.stringValue = @"已写入备用槽并核验通过，请点击「立即重新启动」";
            self.updateButton.title = @"立即重新启动";
            self.updateButton.enabled = YES;
            return;
        }
        NSString *runSha = [json[@"head_sha"] lowercaseString] ?: @"";
        NSString *upSha  = [self.upstreamMainSha lowercaseString] ?: @"";
        NSString *lastVer = [[NSUserDefaults standardUserDefaults] stringForKey:@"lastFlashedVersion"] ?: @"";
        // Stable channel only prompts when a newer stable catalog/release version exists;
        // Fast channel tracks main HEAD commit SHA.
        BOOL upstreamAhead = NO;
        if ([self isFastTrackSelected]) {
            upstreamAhead = (upSha.length >= 7 && runSha.length >= 7 && ![upSha isEqualToString:runSha]);
        } else if ([self isGitHubChannelSelected]) {
            NSString *stableVer = self.upstreamLatestVersion ?: @"";
            NSString *installedBase = [[lastVer componentsSeparatedByString:@" "] firstObject] ?: @"";
            if (stableVer.length > 0 && installedBase.length > 0) {
                upstreamAhead = (compareSemVer(stableVer, installedBase) == NSOrderedDescending);
            }
        }
        if (upstreamAhead) {
            NSString *up7 = [upSha substringToIndex:7];
            NSString *run7 = [runSha substringToIndex:7];
            NSString *upVer = self.upstreamLatestVersion.length ? self.upstreamLatestVersion : up7;
            self.updateTitle.stringValue = [NSString stringWithFormat:@"发现上游新版本 %@", upVer];
            self.updateSize.stringValue = [NSString stringWithFormat:@"上游最新 %@ · 当前已装 %@", up7, run7];
            [self setNotesMarkdown:(self.upstreamLatestNotes.length ? self.upstreamLatestNotes : @"上游仓库已有新的代码提交，点击「云端构建」自动同步并编译最新镜像。")];
            self.progressBar.hidden = YES;
            self.progressLabel.textColor = [NSColor systemBlueColor];
            self.progressLabel.stringValue = @"上游有新提交，请点击「云端构建」自动同步并编译最新镜像";
            self.updateButton.title = @"需先构建";
            self.updateButton.enabled = NO;
            self.cloudBuildButton.enabled = YES;
            [self updateMenuBarSymbol:@"arrow.triangle.2.circlepath" text:@" 有更新" detail:[NSString stringWithFormat:@"发现上游新提交 (%@)，可点云端构建", up7]];
            if (shouldNotify) {
                [self postNotification:@"UniXNU 上游有新版本"
                                  body:[NSString stringWithFormat:@"发现上游提交 %@，打开更新器点「云端构建」即可同步编译。", up7]];
            }
            return;
        }
        self.updateTitle.stringValue = @"你的 UniXNU 已是最新";
        self.updateSize.stringValue = shortSha.length
            ? [NSString stringWithFormat:@"当前版本 %@ · SHA-256 %@…", ver, shortSha]
            : [NSString stringWithFormat:@"当前版本 %@", ver];
        self.notesLabel.stringValue = @"已安装最新可用启动镜像，无需重复更新。";
        self.progressBar.hidden = YES;
        self.progressLabel.textColor = [NSColor systemGreenColor];
        self.progressLabel.stringValue = @"✓ 已是最新版本";
        self.updateButton.title = @"已是最新";
        self.updateButton.enabled = NO;
        return;
    }

    self.updateTitle.stringValue = [NSString stringWithFormat:@"UniXNU %@", ver];
    self.updateSize.stringValue = shortSha.length
        ? [NSString stringWithFormat:@"%.1f MB · SHA-256 %@…", mb, shortSha]
        : [NSString stringWithFormat:@"%.1f MB · GitHub Actions Artifact", mb];
    [self setNotesMarkdown:(json[@"notes"] ?: @"包含内核、图形与视频编解码优化。")];
    self.progressBar.hidden = YES;
    if (self.rollbackBanner.length > 0) {
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = self.rollbackBanner;
    } else {
        self.progressLabel.textColor = [NSColor secondaryLabelColor];
        self.progressLabel.stringValue = @"就绪 · 点击「立即更新」验证密码并下载校验";
    }
    self.updateButton.title = isRollback ? @"立即回退" : @"立即更新";
    self.updateButton.enabled = YES;

    if (shouldNotify) {
        [self postNotification:@"UniXNU 软件更新"
                          body:[NSString stringWithFormat:@"发现可用更新 %@（%.1f MB）", ver, mb]];
    }
}

- (void)probeLoadedLaunchDaemons {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        NSMutableSet<NSString *> *unloaded = [NSMutableSet set];
        for (NSString *lbl in @[@"com.uke.sep-sync", @"com.uke.rotationsync", @"org.unixnu.dynamic-island"]) {
            NSString *plistPath = [NSString stringWithFormat:@"/Library/LaunchDaemons/%@.plist", lbl];
            if (![fm fileExistsAtPath:plistPath]) continue;
            NSString *out = runQuickToolOutput(@"/bin/launchctl", @[@"print", [NSString stringWithFormat:@"system/%@", lbl]]);
            if (out.length == 0) {
                [unloaded addObject:lbl];
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.unloadedDaemonLabels = [unloaded copy];
            [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
        });
    });
}

- (IBAction)checkForUpdate:(id)sender {
    if (self.busy || self.readyToReboot || self.localBuildRunning) return;
    [self refreshSlotStatus];
    // 热插拔支持：每次点击「检查更新」实时重读本地 component-versions.json 台账并重算列表，
    // 删掉/恢复该文件无需重启 App 即可立即切换普通用户与开发者视角。
    [self evaluateUserlandUpdatesFromManifest:(self.manifest ?: @{})];
    // 后台检测已安装但未加载进 launchd 的用户态守护（防 AI 漏执行 bootstrap）
    [self probeLoadedLaunchDaemons];
    [self.spinner startAnimation:nil];
    BOOL isUserTriggered = (sender != nil);
    // 自更新与配套工具探测与个人 Fork/PAT、通道无关：每次检查更新都探测官方 Updater 与 Doctor Release
    [self fetchUpdaterSelfUpdateNotify:!isUserTriggered];
    [self fetchDoctorCompanionUpdateNotify:!isUserTriggered];
    // 官方用户态组件清单独立于个人仓库/PAT/自定义上游，任何通道都刷新一次，
    // 这样「其他可用更新」里的旋转/SEP/Gunyah/灵动岛不会因个人配置或构建失败而消失。
    [self fetchOfficialUserlandChangelog];

    if ([self isLocalBuildChannelSelected]) {
        [self checkLocalBuildStatusInteractive:isUserTriggered];
        return;
    }

    if ([self isGitHubChannelSelected]) {
        [self checkGitHubActionsUpdateNotify:!isUserTriggered];
        return;
    }

    [self stopCloudBuildPolling];
    [self.progressBar stopAnimation:nil];
    self.progressBar.hidden = YES;
    if ([self.manifestSource hasPrefix:@"http://"] || [self.manifestSource hasPrefix:@"https://"]) {
        NSURL *url = [NSURL URLWithString:self.manifestSource];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:15.0];
        [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *r, NSError *err) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if ([self isGitHubChannelSelected]) return;
                [self.spinner stopAnimation:nil];
                if (err || !data) {
                    self.manifest = nil;
                    self.updateTitle.stringValue = @"未连接到更新源";
                    self.updateSize.stringValue = @"请检查 Wi-Fi 网络连接后重试";
                    self.notesLabel.stringValue = err ? err.localizedDescription : @"无返回数据";
                    self.updateButton.title = @"立即更新";
                    self.updateButton.enabled = NO;
                    self.progressLabel.textColor = [NSColor systemRedColor];
                    self.progressLabel.stringValue = @"网络不可用，无法检查更新";
                    return;
                }
                NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                if ([json isKindOfClass:[NSDictionary class]]) {
                    [self applyManifest:json notify:!isUserTriggered];
                }
            });
        }] resume];
    } else {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.18 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self.spinner stopAnimation:nil];
        });
        NSData *data = [NSData dataWithContentsOfFile:self.manifestSource];
        if (!data) {
            self.manifest = nil;
            self.updateTitle.stringValue = @"你的 UniXNU 已是最新";
            self.updateSize.stringValue = [NSString stringWithFormat:@"Xiaomi Pad 7 (uke · %@ RAM) · macOS 27.3", detectedRamDisplayString()];
            self.notesLabel.stringValue = @"未发现本地推送的更新包（/Users/Shared/unixnu-ota/manifest.json）。";
            self.updateButton.enabled = NO;
            return;
        }
        NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([json isKindOfClass:[NSDictionary class]]) {
            [self applyManifest:json notify:!isUserTriggered];
        }
    }
}

- (void)releaseAuthRef {
    if (self.authRef) {
        AuthorizationFree(self.authRef, kAuthorizationFlagDefaults);
        self.authRef = NULL;
    }
}

- (IBAction)startUpdate:(id)sender {
    if ([self isLocalBuildChannelSelected]) {
        if (self.readyToReboot) {
            NSTask *task = [[NSTask alloc] init];
            task.launchPath = @"/usr/bin/osascript";
            task.arguments = @[@"-e", @"tell application \"System Events\" to restart"];
            @try { [task launch]; } @catch (NSException *e) {}
            return;
        }
        if (self.localBuildRunning) {
            [self cancelLocalBuild];
            return;
        }
        if (self.localBuildArtifactPath.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:self.localBuildArtifactPath]) {
            [self installLocalBuiltKernel];
            return;
        }
        if ([self.localBuildProbeJson[@"needs_download"] boolValue] ||
            ![self.localBuildProbeJson[@"xcode"][@"found"] boolValue] ||
            ![self.localBuildProbeJson[@"brew_found"] boolValue]) {
            [self handleSwitchToLocalBuildChannel];
            return;
        }
        [self startLocalBuildAction:@"build" cleanBuild:NO];
        return;
    }
    if (self.lastFailedRunUrl.length > 0 && !self.manifest) {
        [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:self.lastFailedRunUrl]];
        return;
    }
    if (self.readyToReboot) {
        NSTask *task = [[NSTask alloc] init];
        task.launchPath = @"/usr/bin/osascript";
        task.arguments = @[@"-e", @"tell application \"System Events\" to restart"];
        @try { [task launch]; } @catch (NSException *e) {}
        return;
    }
    if (self.busy || !self.manifest) return;
    NSString *urlStr = self.manifest[@"url"];
    if (!urlStr.length) return;

    // Kernel-coupled mandatory userland enforcement: when a kernel major update declares
    // required_userland items that are missing or below min_version, install them first!
    NSMutableArray<NSDictionary *> *mandatoryReady = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *mandatoryUnbuilt = [NSMutableArray array];
    for (NSDictionary *uItem in self.pendingUserlandUpdates) {
        if ([uItem[@"mandatory_with_kernel"] boolValue]) {
            if ([uItem[@"kind"] isEqualToString:@"workflow_dispatch"]) {
                [mandatoryUnbuilt addObject:uItem];
            } else {
                [mandatoryReady addObject:uItem];
            }
        }
    }
    if (mandatoryUnbuilt.count > 0) {
        NSMutableArray<NSString *> *names = [NSMutableArray array];
        for (NSDictionary *u in mandatoryUnbuilt) [names addObject:(u[@"name"] ?: u[@"id"] ?: @"组件")];
        NSAlert *blockAlert = [[NSAlert alloc] init];
        blockAlert.alertStyle = NSAlertStyleWarning;
        blockAlert.messageText = @"此内核大更新要求先构建配套用户态组件";
        blockAlert.informativeText = [NSString stringWithFormat:
            @"为避免内核与用户态版本不匹配，以下必装组件需先在你的个人仓库完成云端构建并安装：\n\n• %@\n\n点击「立即触发构建」将自动为你启动构建，完成后再点「检查更新」即可一并更新。",
            [names componentsJoinedByString:@"\n• "]];
        [blockAlert addButtonWithTitle:@"立即触发构建"];
        [blockAlert addButtonWithTitle:@"取消"];
        if ([blockAlert runModal] == NSAlertFirstButtonReturn) {
            [self installSelectedUserlandItems:mandatoryUnbuilt];
        }
        return;
    }
    if (mandatoryReady.count > 0) {
        NSMutableArray<NSString *> *lines = [NSMutableArray array];
        for (NSDictionary *u in mandatoryReady) {
            NSString *r = [u[@"mandatory_reason"] isKindOfClass:[NSString class]] ? u[@"mandatory_reason"] : @"内核配套更新";
            [lines addObject:[NSString stringWithFormat:@"• %@（%@）", u[@"name"] ?: u[@"id"] ?: @"组件", r]];
        }
        NSAlert *mAlert = [[NSAlert alloc] init];
        mAlert.alertStyle = NSAlertStyleInformational;
        mAlert.messageText = [NSString stringWithFormat:@"此内核大更新需同步更新 %lu 项配套用户态组件", (unsigned long)mandatoryReady.count];
        mAlert.informativeText = [NSString stringWithFormat:
            @"本次更新将先自动安装以下必装配套组件，完成后自动继续更新内核：\n\n%@",
            [lines componentsJoinedByString:@"\n"]];
        [mAlert addButtonWithTitle:@"一并更新"];
        [mAlert addButtonWithTitle:@"取消"];
        if ([mAlert runModal] != NSAlertFirstButtonReturn) return;
        self.continueKernelUpdateAfterUserland = YES;
        [self installSelectedUserlandItems:mandatoryReady];
        return;
    }

    if (self.dryRunSwitch.state == NSControlStateValueOff && kernelSupportsOtaFlash()) {
        BOOL ok = NO, tgtUnboot = NO;
        NSString *act = @"a", *tgt = @"b";
        otaSlotSummary(&ok, &act, &tgt, &tgtUnboot);
        if (!act.length) act = @"a";
        if (!tgt.length) tgt = @"b";
        NSAlert *alert = [[NSAlert alloc] init];
        alert.alertStyle = NSAlertStyleInformational;
        alert.messageText = [NSString stringWithFormat:@"即将写入备用槽位 %@ 并切换启动槽", [tgt uppercaseString]];
        alert.informativeText = [NSString stringWithFormat:
            @"• 如果更新包有问题导致无法启动（可能会自动关机），手动开机重试 4 次后会自动回滚到当前健康槽位（boot_%@）。\n\n"
            @"• 如需手动提前切回，可在 fastboot 下执行：\n"
            @"  fastboot set_active %@ && fastboot reboot", act, act];
        [alert addButtonWithTitle:@"继续更新"];
        [alert addButtonWithTitle:@"取消"];
        if ([alert runModal] != NSAlertFirstButtonReturn) {
            return;
        }
    }

    [self releaseAuthRef];
    self.updateButton.enabled = NO;
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    self.progressLabel.stringValue = @"等待管理员密码授权…";

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        AuthorizationRef authRef = NULL;
        OSStatus st = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &authRef);
        if (st == errAuthorizationSuccess && authRef) {
            AuthorizationItem right = { kAuthorizationRightExecute, 0, NULL, 0 };
            AuthorizationRights rights = { 1, &right };
            const char *prompt = "UniXNU 更新器需要管理员密码以验证并写入备用启动槽位。";
            AuthorizationItem envItem = { kAuthorizationEnvironmentPrompt, strlen(prompt), (void *)prompt, 0 };
            AuthorizationEnvironment env = { 1, &envItem };
            AuthorizationFlags flags = kAuthorizationFlagDefaults |
                                       kAuthorizationFlagInteractionAllowed |
                                       kAuthorizationFlagExtendRights |
                                       kAuthorizationFlagPreAuthorize;
            st = AuthorizationCopyRights(authRef, &rights, &env, flags, NULL);
            if (st != errAuthorizationSuccess) {
                AuthorizationFree(authRef, kAuthorizationFlagDefaults);
                authRef = NULL;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (st != errAuthorizationSuccess || !authRef) {
                self.updateButton.enabled = YES;
                self.progressLabel.textColor = [NSColor secondaryLabelColor];
                self.progressLabel.stringValue = (st == errAuthorizationCanceled)
                    ? @"已取消密码授权"
                    : [NSString stringWithFormat:@"授权未通过 (err=%d)", (int)st];
                return;
            }
            self.authRef = authRef;
            [self beginDownload:urlStr];
        });
    });
}

- (void)beginDownload:(NSString *)urlStr {
    // Keep any partial part_*.bin chunks matching the same URL so quitting & reopening resumes!
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *prevUrl = [ud stringForKey:@"activeDownloadUrl"] ?: @"";
    if (![prevUrl isEqualToString:urlStr]) {
        cleanupStagedImages();
        [ud setObject:urlStr forKey:@"activeDownloadUrl"];
        [ud synchronize];
    }

    self.busy = YES;
    self.mtDownloadCancelled = NO;
    self.updateButton.enabled = NO;
    self.updateButton.title = @"连接中…";
    self.checkButton.enabled = NO;
    self.cloudBuildButton.enabled = NO;
    self.progressBar.hidden = NO;
    self.progressBar.indeterminate = NO;
    self.progressBar.doubleValue = 0.0;
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    BOOL isAuth = [self.manifest[@"requires_auth"] boolValue];
    self.progressLabel.stringValue = isAuth
        ? @"正在解析个人 GitHub Actions Artifact 下载地址…"
        : @"正在探测多线程下载支持…";
    [self updateMenuBarSymbol:@"arrow.down.circle" text:@" 0%" detail:@"正在准备多线程下载…"];

    // Step 1: Probe final URL (following 302 redirect off api.github.com without Authorization) & Range support
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *pat = isAuth ? loadGitHubPAT() : @"";
        NSURLSessionConfiguration *pcfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        pcfg.timeoutIntervalForRequest = 20.0;
        NSURLSession *probeSession = [NSURLSession sessionWithConfiguration:pcfg delegate:self delegateQueue:nil];

        NSMutableURLRequest *probeReq = isAuth
            ? [self githubRequest:urlStr method:@"GET" pat:pat]
            : [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
        [probeReq setValue:@"bytes=0-0" forHTTPHeaderField:@"Range"];

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSURL *resolvedURL = [NSURL URLWithString:urlStr];
        __block int64_t totalBytes = 0;
        __block BOOL supportsRange = NO;

        [[probeSession dataTaskWithRequest:probeReq completionHandler:^(NSData *d, NSURLResponse *resp, NSError *err) {
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
            if (!err && hr) {
                if (hr.URL) resolvedURL = hr.URL;
                NSString *cr = hr.allHeaderFields[@"Content-Range"] ?: hr.allHeaderFields[@"content-range"];
                if (hr.statusCode == 206 && cr.length > 0) {
                    NSRange slash = [cr rangeOfString:@"/"];
                    if (slash.location != NSNotFound) {
                        totalBytes = [[cr substringFromIndex:slash.location + 1] longLongValue];
                        supportsRange = (totalBytes > 0);
                    }
                } else if (hr.statusCode == 200) {
                    totalBytes = hr.expectedContentLength;
                    NSString *ar = [hr.allHeaderFields[@"Accept-Ranges"] lowercaseString] ?: @"";
                    supportsRange = [ar containsString:@"bytes"] && totalBytes > 0;
                }
            }
            dispatch_semaphore_signal(sem);
        }] resume];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)));
        [probeSession finishTasksAndInvalidate];

        dispatch_async(dispatch_get_main_queue(), ^{
            if (supportsRange && totalBytes >= 4 * 1024 * 1024) {
                [self startMultiThreadedDownloadWithURL:resolvedURL totalBytes:totalBytes];
            } else {
                [self startSingleStreamDownload:urlStr isAuth:isAuth];
            }
        });
    });
}

- (void)startSingleStreamDownload:(NSString *)urlStr isAuth:(BOOL)isAuth {
    self.dlStartTime = [NSDate timeIntervalSinceReferenceDate];
    self.progressLabel.stringValue = isAuth
        ? @"正在从个人 GitHub Actions 下载 Artifact…"
        : @"正在从本地更新源下载…";
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 30.0;
    cfg.timeoutIntervalForResource = 600.0;
    self.session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:[NSOperationQueue mainQueue]];
    NSMutableURLRequest *req = isAuth
        ? [self githubRequest:urlStr method:@"GET" pat:loadGitHubPAT()]
        : [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    self.downloadTask = [self.session downloadTaskWithRequest:req];
    [self.downloadTask resume];
}

- (void)pollMultiThreadProgress {
    int64_t done = atomic_load(&_mtBytesDone);
    int64_t total = self.mtTotalBytes;
    if (total <= 0) return;
    double pct = MIN(100.0, (double)done * 100.0 / (double)total);
    double elapsed = MAX(0.1, [NSDate timeIntervalSinceReferenceDate] - self.dlStartTime);
    double mbps = ((double)done / 1048576.0) / elapsed;
    self.progressBar.doubleValue = pct;
    self.updateButton.title = [NSString stringWithFormat:@"%.0f%%", pct];
    NSString *txt = [NSString stringWithFormat:@"多线程下载 (6 线程)… %.1f / %.1f MB · %.1f MB/s",
                     done / 1048576.0, total / 1048576.0, mbps];
    self.progressLabel.stringValue = txt;
    [self updateMenuBarSymbol:@"arrow.down.circle" text:[NSString stringWithFormat:@" %.0f%%", pct] detail:txt];
}

- (void)startMultiThreadedDownloadWithURL:(NSURL *)resolvedURL totalBytes:(int64_t)totalBytes {
    const int kThreads = 6;
    NSString *stageDir = userStageDir();
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:stageDir
  withIntermediateDirectories:YES
                   attributes:@{NSFilePosixPermissions: @(0700)}
                        error:nil];

    self.mtTotalBytes = totalBytes;
    self.dlStartTime = [NSDate timeIntervalSinceReferenceDate];
    atomic_store(&_mtBytesDone, 0);

    self.mtProgressTimer = [NSTimer scheduledTimerWithTimeInterval:0.15
                                                            target:self
                                                          selector:@selector(pollMultiThreadProgress)
                                                          userInfo:nil
                                                           repeats:YES];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int64_t sliceSize = (totalBytes + kThreads - 1) / kThreads;
        dispatch_group_t grp = dispatch_group_create();
        __block BOOL anyFailed = NO;
        __block NSString *failReason = nil;

        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest = 30.0;
        cfg.timeoutIntervalForResource = 600.0;
        cfg.HTTPMaximumConnectionsPerHost = kThreads + 2;
        NSURLSession *mtSession = [NSURLSession sessionWithConfiguration:cfg];

        for (int i = 0; i < kThreads; i++) {
            int64_t start = (int64_t)i * sliceSize;
            if (start >= totalBytes) break;
            int64_t end = MIN(totalBytes - 1, start + sliceSize - 1);
            int64_t expectedLen = end - start + 1;
            NSString *partPath = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"part_%d.bin", i]];

            // Resume support: skip already-completed chunk from a previous interrupted run
            NSDictionary *attrs = [fm attributesOfItemAtPath:partPath error:nil];
            if (attrs && [attrs[NSFileSize] longLongValue] == expectedLen) {
                atomic_fetch_add(&_mtBytesDone, expectedLen);
                continue;
            }

            dispatch_group_enter(grp);
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                BOOL ok = NO;
                for (int attempt = 0; attempt < 3 && !ok && !self.mtDownloadCancelled; attempt++) {
                    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:resolvedURL];
                    [req setValue:[NSString stringWithFormat:@"bytes=%lld-%lld", start, end] forHTTPHeaderField:@"Range"];
                    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                    __block NSData *chunkData = nil;
                    __block NSError *chunkErr = nil;
                    __block NSInteger code = 0;
                    [[mtSession dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                        code = ((NSHTTPURLResponse *)r).statusCode;
                        chunkData = d;
                        chunkErr = e;
                        dispatch_semaphore_signal(sem);
                    }] resume];
                    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);

                    if (!chunkErr && (code == 206 || code == 200) && (int64_t)chunkData.length == expectedLen) {
                        if ([chunkData writeToFile:partPath atomically:YES]) {
                            atomic_fetch_add(&_mtBytesDone, expectedLen);
                            ok = YES;
                        }
                    } else if (attempt == 2) {
                        failReason = chunkErr ? chunkErr.localizedDescription
                                              : [NSString stringWithFormat:@"分片 %d HTTP %ld", i, (long)code];
                    }
                }
                if (!ok) anyFailed = YES;
                dispatch_group_leave(grp);
            });
        }

        dispatch_group_wait(grp, DISPATCH_TIME_FOREVER);
        [mtSession finishTasksAndInvalidate];

        if (anyFailed || self.mtDownloadCancelled) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self.mtProgressTimer invalidate];
                self.mtProgressTimer = nil;
                self.busy = NO;
                self.checkButton.enabled = YES;
                self.cloudBuildButton.enabled = YES;
                self.updateButton.enabled = YES;
                self.updateButton.title = @"继续下载";
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = [NSString stringWithFormat:@"多线程下载中断：%@（已保留分片可续传）", failReason ?: @"网络错误"];
                [self updateMenuBarBadge:@"" detail:@"状态：下载中断（可续传）"];
            });
            return;
        }

        // Merge parts into target file
        BOOL isZip = [self.manifest[@"is_zip"] boolValue];
        NSString *fname = self.manifest[@"filename"] ?: @"vendor_boot_ota.img";
        NSString *dest = [stageDir stringByAppendingPathComponent:(isZip ? @"artifact.zip" : fname)];
        [fm removeItemAtPath:dest error:nil];
        [fm createFileAtPath:dest contents:nil attributes:nil];
        NSFileHandle *outFh = [NSFileHandle fileHandleForWritingAtPath:dest];
        for (int i = 0; i < kThreads; i++) {
            NSString *partPath = [stageDir stringByAppendingPathComponent:[NSString stringWithFormat:@"part_%d.bin", i]];
            if (![fm fileExistsAtPath:partPath]) continue;
            @autoreleasepool {
                NSData *pd = [NSData dataWithContentsOfFile:partPath];
                if (pd.length > 0) [outFh writeData:pd];
            }
            [fm removeItemAtPath:partPath error:nil];
        }
        [outFh closeFile];
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"activeDownloadUrl"];
        [[NSUserDefaults standardUserDefaults] synchronize];

        dispatch_async(dispatch_get_main_queue(), ^{
            [self.mtProgressTimer invalidate];
            self.mtProgressTimer = nil;
            self.progressBar.doubleValue = 100.0;
            [self finishDownloadedFileAtPath:dest isZip:isZip];
        });
    });
}

// Strip Authorization header when GitHub redirects artifact download to Azure Blob Storage
- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest *))completionHandler {
    NSMutableURLRequest *next = [request mutableCopy];
    if (![request.URL.host isEqualToString:@"api.github.com"]) {
        [next setValue:nil forHTTPHeaderField:@"Authorization"];
    }
    completionHandler(next);
}

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(int64_t)bytesWritten
 totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    if (totalBytesExpectedToWrite > 0) {
        double pct = (double)totalBytesWritten * 100.0 / (double)totalBytesExpectedToWrite;
        self.progressBar.doubleValue = pct;
        self.updateButton.title = [NSString stringWithFormat:@"%.0f%%", pct];
        NSString *txt = [NSString stringWithFormat:@"正在下载… %.1f / %.1f MB",
                         totalBytesWritten / 1048576.0,
                         totalBytesExpectedToWrite / 1048576.0];
        self.progressLabel.stringValue = txt;
        [self updateMenuBarSymbol:@"arrow.down.circle" text:[NSString stringWithFormat:@" %.0f%%", pct] detail:txt];
    } else {
        NSString *txt = [NSString stringWithFormat:@"正在下载… %.1f MB",
                         totalBytesWritten / 1048576.0];
        self.progressLabel.stringValue = txt;
        [self updateMenuBarSymbol:@"arrow.down.circle" text:@"" detail:txt];
    }
}

- (void)URLSession:(NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
didFinishDownloadingToURL:(NSURL *)location {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *stageDir = userStageDir();
    [fm createDirectoryAtPath:stageDir
  withIntermediateDirectories:YES
                   attributes:@{NSFilePosixPermissions: @(0700)}
                        error:nil];

    BOOL isZip = [self.manifest[@"is_zip"] boolValue];
    NSString *fname = self.manifest[@"filename"] ?: @"vendor_boot_ota.img";
    NSString *dest = [stageDir stringByAppendingPathComponent:(isZip ? @"artifact.zip" : fname)];
    [fm removeItemAtPath:dest error:nil];
    NSError *mvErr = nil;
    if (![fm moveItemAtURL:location toURL:[NSURL fileURLWithPath:dest] error:&mvErr]) {
        self.busy = NO;
        self.checkButton.enabled = YES;
        self.cloudBuildButton.enabled = YES;
        self.updateButton.enabled = YES;
        self.updateButton.title = @"重试";
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"保存失败：%@", mvErr.localizedDescription];
        [self updateMenuBarBadge:@"" detail:@"状态：保存失败"];
        return;
    }
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"activeDownloadUrl"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [self finishDownloadedFileAtPath:dest isZip:isZip];
}

- (void)finishDownloadedFileAtPath:(NSString *)dest isZip:(BOOL)isZip {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *stageDir = userStageDir();
    self.progressLabel.stringValue = isZip ? @"正在解压 Artifact 并校验 SHA-256…" : @"正在校验 SHA-256…";
    [self updateMenuBarSymbol:@"checkmark.shield" text:@"" detail:@"正在解压并校验 SHA-256…"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *imgPath = dest;
        NSString *expected = [self.manifest[@"sha256"] lowercaseString];
        NSString *errMsg = nil;

        BOOL isKernelMin = [self.manifest[@"is_kernel_min"] boolValue];
        BOOL extractedKernelOnly = NO;
        NSString *detachedSigText = [self.manifest[@"ed25519_sig"] isKindOfClass:[NSString class]]
            ? self.manifest[@"ed25519_sig"] : @"";
        if (isZip) {
            NSString *unDir = [stageDir stringByAppendingPathComponent:@"unzipped"];
            if (!runUnzip(dest, unDir)) {
                errMsg = @"解压 Actions Artifact (.zip) 失败";
            } else {
                NSString *mf = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n isEqualToString:@"ota-manifest.json"];
                });
                if (mf) {
                    NSData *md = [NSData dataWithContentsOfFile:mf];
                    NSDictionary *mj = md ? [NSJSONSerialization JSONObjectWithData:md options:0 error:nil] : nil;
                    if ([mj isKindOfClass:[NSDictionary class]]) {
                        if ([mj[@"sha256"] isKindOfClass:[NSString class]]) {
                            expected = [mj[@"sha256"] lowercaseString];
                        }
                        if ([mj[@"ed25519_sig"] isKindOfClass:[NSString class]] && detachedSigText.length == 0) {
                            detachedSigText = mj[@"ed25519_sig"];
                        }
                    }
                }
                NSString *foundImg = findFileRecursive(unDir, ^BOOL(NSString *n) {
                    return [n hasPrefix:@"vendor_boot"] && [n hasSuffix:@".img"];
                });
                if (!foundImg) {
                    foundImg = findFileRecursive(unDir, ^BOOL(NSString *n) {
                        return [n isEqualToString:@"payload.img"] || [n hasSuffix:@".img"];
                    });
                }
                if (!foundImg) {
                    NSString *foundKernel = findFileRecursive(unDir, ^BOOL(NSString *n) {
                        return [n isEqualToString:@"kernel.macho"];
                    });
                    if (foundKernel) {
                        extractedKernelOnly = YES;
                        NSString *kshaFile = findFileRecursive(unDir, ^BOOL(NSString *n) {
                            return [n isEqualToString:@"kernel.macho.sha256"];
                        });
                        if (kshaFile) {
                            NSString *kshaTxt = [NSString stringWithContentsOfFile:kshaFile encoding:NSUTF8StringEncoding error:nil];
                            NSString *parsed = parseFirstSha256HexFromText(kshaTxt);
                            if (parsed.length == 64) expected = parsed;
                        }
                        foundImg = foundKernel;
                    }
                }
                if (foundImg && detachedSigText.length == 0) {
                    NSString *wantSigName = [[foundImg lastPathComponent] stringByAppendingString:@".sig"];
                    NSString *sigFile = findFileRecursive(unDir, ^BOOL(NSString *n) {
                        return [n isEqualToString:wantSigName];
                    });
                    if (sigFile) {
                        NSString *st = [NSString stringWithContentsOfFile:sigFile encoding:NSUTF8StringEncoding error:nil];
                        detachedSigText = [st stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
                    }
                }
                if (!foundImg) {
                    errMsg = isKernelMin
                        ? @"Artifact 中未找到 kernel.macho（构建可能未完成预链接）"
                        : @"Artifact 中未找到 vendor_boot*.img 或 kernel.macho";
                } else {
                    NSString *finalImg = [stageDir stringByAppendingPathComponent:[foundImg lastPathComponent]];
                    [fm removeItemAtPath:finalImg error:nil];
                    [fm moveItemAtPath:foundImg toPath:finalImg error:nil];
                    imgPath = finalImg;
                }
                [fm removeItemAtPath:unDir error:nil];
            }
            [fm removeItemAtPath:dest error:nil];
        }

        NSString *actual = errMsg ? nil : sha256OfFile(imgPath);
        if (!errMsg) {
            uint8_t edPub[UNIXNU_ED25519_PUBKEY_LEN];
            if (loadTrustedEd25519PubKey32(edPub, NULL)) {
                if (!verifyEd25519FileSignature(actual, detachedSigText, edPub)) {
                    [fm removeItemAtPath:imgPath error:nil];
                    errMsg = @"安全拦截：OTA 镜像/内核 Ed25519 签名缺失或验证失败";
                }
            }
        }
        if (!errMsg) {
            NSString *hdrErr = nil;
            if (extractedKernelOnly || isKernelMin) {
                if (!verifyArm64MachOHeader(imgPath, &hdrErr)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：kernel.macho 结构校验失败（%@）", hdrErr ?: @"格式异常"];
                }
            } else {
                if (!verifyVendorBootImageHeader(imgPath, &hdrErr)) {
                    errMsg = [NSString stringWithFormat:@"安全拦截：启动镜像结构校验失败（%@）", hdrErr ?: @"格式异常"];
                }
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.busy = NO;
            self.checkButton.enabled = YES;
            self.cloudBuildButton.enabled = YES;
            if (errMsg) {
                [self releaseAuthRef];
                self.updateButton.enabled = YES;
                self.updateButton.title = @"重试";
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = errMsg;
                [self updateMenuBarBadge:@"" detail:@"状态：解压或校验失败"];
                return;
            }
            if (expected.length > 0 && ![actual isEqualToString:expected]) {
                [fm removeItemAtPath:imgPath error:nil];
                [self releaseAuthRef];
                self.updateButton.enabled = YES;
                self.updateButton.title = @"重试";
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = @"SHA-256 校验失败";
                [self updateMenuBarBadge:@"" detail:@"状态：SHA-256 校验失败"];
                return;
            }
            if (extractedKernelOnly || isKernelMin) {
                if (self.dryRunSwitch.state == NSControlStateValueOff &&
                    kernelSupportsOtaFlash() && kernelSupportsOtaDumpActive() && self.authRef) {
                    NSString *coupledGpu = self.pendingCoupledGpuBundlePath;
                    self.pendingCoupledGpuBundlePath = nil;
                    [self repackActiveVendorBootWithKernelPath:imgPath gpuBundlePath:coupledGpu];
                    return;
                }
                [self releaseAuthRef];
                self.progressBar.doubleValue = 100.0;
                self.updateButton.title = @"已暂存";
                self.updateButton.enabled = NO;
                self.progressLabel.textColor = [NSColor systemGreenColor];
                self.progressLabel.stringValue = [NSString stringWithFormat:@"✓ kernel.macho 校验通过并已暂存 (%@)", [imgPath lastPathComponent]];
                [self updateMenuBarBadge:@"" detail:@"状态：kernel.macho 已校验暂存"];
                [self postNotification:@"UniXNU 内核组件已下载"
                                  body:@"kernel.macho SHA-256 校验通过并已暂存（组件包模式，未写入分区）。"];
                return;
            }
            if (self.dryRunSwitch.state == NSControlStateValueOn || !kernelSupportsOtaFlash() || !self.authRef) {
                [self releaseAuthRef];
                self.progressBar.doubleValue = 100.0;
                self.updateButton.title = @"已就绪";
                self.updateButton.enabled = NO;
                self.progressLabel.textColor = [NSColor systemGreenColor];
                self.progressLabel.stringValue = @"✓ 校验通过并已暂存（A/B 演练模式）";
                [self updateMenuBarBadge:@"" detail:@"状态：下载校验完成（演练模式）"];
                [self postNotification:@"UniXNU 更新下载完成" body:@"校验通过并已暂存（演练模式）。"];
                return;
            }
            [self flashInactiveSlotWithPath:imgPath sha256:actual];
        });
    });
}

- (void)repackActiveVendorBootWithKernelPath:(NSString *)kernelPath
                               gpuBundlePath:(NSString *)gpuBundlePath {
    AuthorizationRef auth = self.authRef;
    if (!auth) return;
    BOOL isTrustOnly = (!kernelPath.length && !gpuBundlePath.length);
    BOOL isGpuOnly = (!kernelPath.length && gpuBundlePath.length > 0);
    self.busy = YES;
    self.updateButton.enabled = NO;
    self.updateButton.title = @"封装中…";
    self.checkButton.enabled = NO;
    self.cloudBuildButton.enabled = NO;
    self.progressBar.hidden = NO;
    self.progressBar.indeterminate = YES;
    [self.progressBar startAnimation:nil];
    self.progressLabel.textColor = [NSColor systemOrangeColor];
    self.progressLabel.stringValue = isTrustOnly
        ? @"正在读取活动槽 vendor_boot 并按 trust-registry.json 同步合成 trustcache…"
        : (isGpuOnly
            ? @"正在读取活动槽 vendor_boot 并就地替换 NativeAdrenoMetalV2 与 trustcache…"
            : @"正在从当前活动槽读取 vendor_boot 并就地替换 kernel.macho…");
    [self updateMenuBarSymbol:@"shippingbox" text:@"" detail:@"状态：就地封装 vendor_boot 镜像…"];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *stageRoot = userStageDir();
        NSString *workDir = [stageRoot stringByAppendingPathComponent:
                             [NSString stringWithFormat:@"repack-%@", [[NSUUID UUID] UUIDString]]];
        [fm createDirectoryAtPath:workDir
      withIntermediateDirectories:YES
                       attributes:@{NSFilePosixPermissions: @(0700)}
                            error:nil];
        NSString *activeVb = [workDir stringByAppendingPathComponent:@"active_vendor_boot.img"];
        NSString *repackedVb = [stageRoot stringByAppendingPathComponent:@"vendor_boot_repacked.img"];
        NSString *tmpRegOut = [workDir stringByAppendingPathComponent:@"trust-registry.json"];
        [fm removeItemAtPath:repackedVb error:nil];

        NSString *errMsg = nil;
        NSString *dumpArg = [NSString stringWithFormat:@"kern.unixnu_ota_dump_active=vendor_boot:%@", activeVb];
        char *dumpArgs[] = { "-w", (char *)dumpArg.UTF8String, NULL };
        OSStatus dst = runRootBinary(auth, "/usr/sbin/sysctl", dumpArgs);
        struct stat vbSt;
        if (dst != errAuthorizationSuccess ||
            stat(activeVb.fileSystemRepresentation, &vbSt) != 0 ||
            vbSt.st_size < (off_t)(16 * 1024 * 1024)) {
            errMsg = [NSString stringWithFormat:@"读取当前活动槽 vendor_boot 失败 (err=%d, size=%lld)",
                      (int)dst, (stat(activeVb.fileSystemRepresentation, &vbSt) == 0 ? (long long)vbSt.st_size : -1LL)];
        }
        if (!errMsg) {
            char *chmodArgs[] = { "0644", (char *)activeVb.fileSystemRepresentation, NULL };
            (void)runRootBinary(auth, "/bin/chmod", chmodArgs);

            dispatch_async(dispatch_get_main_queue(), ^{
                self.progressLabel.stringValue = isGpuOnly
                    ? @"正在重封 NGPUADD2 gpuaddon 并按 trust-registry.json 合成 trustcache…"
                    : @"正在补齐 FIPS HMAC、LZMA 压缩并同步 trust-registry.json…";
            });

            static NSString *const kRepackPy =
                @"import hashlib,hmac,json,lzma,os,re,shutil,struct,subprocess,sys,tempfile,zlib\n"
                @"vb_in,k_in,gpu_dir,reg_in,reg_out,vb_out=sys.argv[1:7]\n"
                @"UPD_TC_UUID=b'UNIXNUUPDTRTRUST'\n"
                @"with open(vb_in,'rb') as f: hdr=f.read(4096)\n"
                @"magic,ver,ps,_,_,vram_sz=struct.unpack_from('<8sIIIII',hdr,0)\n"
                @"if magic!=b'VNDRBOOT' or ver!=4 or ps!=4096 or vram_sz<16777216:\n"
                @"  raise SystemExit('invalid active VNDRBOOT header')\n"
                @"hdr_sz=struct.unpack_from('<I',hdr,2096)[0]\n"
                @"ram_off=((hdr_sz+ps-1)//ps)*ps\n"
                @"reg={'version':1,'components':{}}\n"
                @"if reg_in and os.path.isfile(reg_in):\n"
                @"  try:\n"
                @"    loaded=json.load(open(reg_in,'r',encoding='utf-8'))\n"
                @"    if isinstance(loaded,dict) and isinstance(loaded.get('components'),dict): reg=loaded\n"
                @"  except Exception: pass\n"
                @"k_blob=None\n"
                @"if k_in:\n"
                @"  kdata=bytearray(open(k_in,'rb').read())\n"
                @"  mg,cpu,sub,kind=struct.unpack_from('<4I',kdata,0)\n"
                @"  khdr=0\n"
                @"  if mg==0xfeedfacf and kind==12:\n"
                @"    off=32\n"
                @"    for _ in range(struct.unpack_from('<I',kdata,16)[0]):\n"
                @"      c,l=struct.unpack_from('<II',kdata,off)\n"
                @"      if c==0x80000035:\n"
                @"        no=struct.unpack_from('<I',kdata,off+24)[0]\n"
                @"        if kdata[off+no:kdata.index(b'\\0',off+no)]==b'com.apple.kernel':\n"
                @"          khdr=struct.unpack_from('<Q',kdata,off+16)[0]; break\n"
                @"      off+=l\n"
                @"  if khdr:\n"
                @"    off=khdr+32; code=None; integ=None\n"
                @"    for _ in range(struct.unpack_from('<I',kdata,khdr+16)[0]):\n"
                @"      c,l=struct.unpack_from('<II',kdata,off)\n"
                @"      if c==0x19:\n"
                @"        for i in range(struct.unpack_from('<I',kdata,off+64)[0]):\n"
                @"          s=off+72+i*80\n"
                @"          sn,sgn,addr,ssz,pos=struct.unpack_from('<16s16sQQI',kdata,s)\n"
                @"          sn,sgn=sn.rstrip(b'\\0'),sgn.rstrip(b'\\0')\n"
                @"          if sn==b'__text' and sgn in (b'__TEXT',b'__TEXT_EXEC') and code is None: code=(pos,ssz)\n"
                @"          if sn==b'__fips_hmacs' and ssz==32: integ=pos\n"
                @"      off+=l\n"
                @"    if code and integ:\n"
                @"      kdata[integ:integ+32]=hmac.digest(b'\\0',kdata[code[0]:code[0]+code[1]],'sha256')\n"
                @"  k_blob=bytearray(lzma.compress(bytes(kdata),format=lzma.FORMAT_ALONE,preset=6))\n"
                @"  k_blob[5:13]=struct.pack('<Q',len(kdata))\n"
                @"if gpu_dir:\n"
                @"  exe=os.path.join(gpu_dir,'Contents','MacOS','NativeAdrenoMetalV2')\n"
                @"  if not os.path.isfile(exe): raise SystemExit('NativeAdrenoMetalV2 binary missing')\n"
                @"  cs=subprocess.run(['/usr/bin/codesign','-dvvv',exe],capture_output=True,text=True)\n"
                @"  m=re.search(r'^CDHash=([0-9a-fA-F]{40})\\b',cs.stderr+'\\n'+cs.stdout,re.M)\n"
                @"  if not m: raise SystemExit('failed to extract CDHash for NativeAdrenoMetalV2')\n"
                @"  reg['components']['nativemetal-v2']=[m.group(1).lower()]\n"
                @"di_bm='/private/var/ngpu/npu/bin/uke-bind-mount'\n"
                @"if os.path.isfile(di_bm) and not reg.get('components',{}).get('dynamic-island'):\n"
                @"  cs=subprocess.run(['/usr/bin/codesign','-dvvv',di_bm],capture_output=True,text=True)\n"
                @"  m=re.search(r'^CDHash=([0-9a-fA-F]{40})\\b',cs.stderr+'\\n'+cs.stdout,re.M)\n"
                @"  if m: reg.setdefault('components',{})['dynamic-island']=[m.group(1).lower()]\n"
                @"def rebuild_gpuaddon(old_bytes,bdir):\n"
                @"  if len(old_bytes)<24 or old_bytes[:8]!=b'NGPUADD2': raise SystemExit('invalid NGPUADD2 gpuaddon')\n"
                @"  cnt,rsv,tot=struct.unpack_from('<IIQ',old_bytes,8)\n"
                @"  if tot!=len(old_bytes) or not cnt: raise SystemExit('corrupt NGPUADD2 header')\n"
                @"  at=24; kept=[]\n"
                @"  prefix='GPUBundles/NativeAdrenoMetalV2.bundle/'\n"
                @"  for _ in range(cnt):\n"
                @"    nl,mode,sz,pk=struct.unpack_from('<IIQQ',old_bytes,at); at+=24\n"
                @"    npad=(nl+7)&~7; ppad=(pk+7)&~7\n"
                @"    nm=old_bytes[at:at+nl].split(b'\\0',1)[0].decode()\n"
                @"    zdata=old_bytes[at+npad:at+npad+pk]; at+=npad+ppad\n"
                @"    if not nm.startswith(prefix): kept.append((nm,mode,sz,zdata))\n"
                @"  for root,_,files in os.walk(bdir):\n"
                @"    for fn in sorted(files):\n"
                @"      fp=os.path.join(root,fn)\n"
                @"      if os.path.islink(fp): continue\n"
                @"      rel=os.path.relpath(fp,bdir).replace(os.sep,'/')\n"
                @"      raw=open(fp,'rb').read(); st=os.stat(fp)\n"
                @"      mode=0o755 if (st.st_mode&0o111) else 0o644\n"
                @"      kept.append((prefix+rel,mode,len(raw),zlib.compress(raw,6)))\n"
                @"  body=bytearray()\n"
                @"  for nm,mode,sz,zdata in kept:\n"
                @"    nb=nm.encode('utf-8')+b'\\0'\n"
                @"    npad=(len(nb)+7)&~7; ppad=(len(zdata)+7)&~7\n"
                @"    body+=struct.pack('<IIQQ',len(nb),mode,sz,len(zdata))\n"
                @"    body+=nb+bytes(npad-len(nb))+zdata+bytes(ppad-len(zdata))\n"
                @"  return struct.pack('<8sIIQ',b'NGPUADD2',len(kept),0,24+len(body))+bytes(body)\n"
                @"def rebuild_trustcache(old_tc,cdhashes):\n"
                @"  if not cdhashes: return old_tc\n"
                @"  cnt=struct.unpack_from('<I',old_tc,0)[0]\n"
                @"  offs=list(struct.unpack_from(f'<{cnt}I',old_tc,4))\n"
                @"  mods=[]\n"
                @"  for i,o in enumerate(offs):\n"
                @"    end=offs[i+1] if i+1<cnt else len(old_tc)\n"
                @"    mbytes=old_tc[o:end]\n"
                @"    if len(mbytes)>=24 and mbytes[4:20]==UPD_TC_UUID: continue\n"
                @"    mods.append(mbytes)\n"
                @"  uniq=sorted({bytes.fromhex(h) for h in cdhashes if len(h)==40})\n"
                @"  if uniq:\n"
                @"    um=bytearray(struct.pack('<I16sI',2,UPD_TC_UUID,len(uniq)))\n"
                @"    for d in uniq: um+=d+b'\\x02\\x00\\x00\\x00'\n"
                @"    mods.append(bytes(um))\n"
                @"  hdr_len=((4+4*len(mods))+7)&~7\n"
                @"  new_offs=[]; cur=hdr_len\n"
                @"  for m in mods:\n"
                @"    new_offs.append(cur); cur+=(len(m)+7)&~7\n"
                @"  out=bytearray(struct.pack(f'<I{len(mods)}I',len(mods),*new_offs))\n"
                @"  out+=bytes(hdr_len-len(out))\n"
                @"  for m in mods:\n"
                @"    out+=m+bytes(((len(m)+7)&~7)-len(m))\n"
                @"  return bytes(out)\n"
                @"all_cdh=[h for arr in reg.get('components',{}).values() for h in (arr if isinstance(arr,list) else [])]\n"
                @"td=tempfile.mkdtemp(prefix='uxrepack-')\n"
                @"mnt=os.path.join(td,'mnt'); pimg=os.path.join(td,'payload.img')\n"
                @"os.mkdir(mnt); attached=False\n"
                @"try:\n"
                @"  with open(vb_in,'rb') as fi, open(pimg,'wb') as fo:\n"
                @"    fi.seek(ram_off); rem=vram_sz\n"
                @"    while rem>0:\n"
                @"      b=fi.read(min(1048576,rem)); fo.write(b); rem-=len(b)\n"
                @"  subprocess.run(['/usr/bin/hdiutil','attach','-imagekey','diskimage-class=CRawDiskImage','-nobrowse','-mountpoint',mnt,pimg],check=True,stdout=subprocess.DEVNULL)\n"
                @"  attached=True\n"
                @"  pl=os.path.join(mnt,'EFI','UniXNU','Payloads')\n"
                @"  if not os.path.isdir(pl): raise SystemExit('EFI/UniXNU/Payloads missing in active payload')\n"
                @"  if k_blob is not None:\n"
                @"    raw_k=os.path.join(pl,'kernel.macho')\n"
                @"    if os.path.exists(raw_k): os.remove(raw_k)\n"
                @"    with open(os.path.join(pl,'kernel.macho.lzma'),'wb') as fk: fk.write(k_blob)\n"
                @"  if gpu_dir:\n"
                @"    ga_p=os.path.join(pl,'kernel.macho.gpuaddon')\n"
                @"    new_ga=rebuild_gpuaddon(open(ga_p,'rb').read(),gpu_dir)\n"
                @"    with open(ga_p,'wb') as fg: fg.write(new_ga)\n"
                @"  tc_p=os.path.join(pl,'kernel.macho.trustcache')\n"
                @"  if all_cdh and os.path.isfile(tc_p):\n"
                @"    new_tc=rebuild_trustcache(open(tc_p,'rb').read(),all_cdh)\n"
                @"    with open(tc_p,'wb') as ft: ft.write(new_tc)\n"
                @"  subprocess.run(['/bin/sync'],check=False)\n"
                @"  subprocess.run(['/usr/bin/hdiutil','detach',mnt],check=True,stdout=subprocess.DEVNULL)\n"
                @"  attached=False\n"
                @"  shutil.copyfile(vb_in,vb_out)\n"
                @"  with open(vb_out,'r+b') as fo, open(pimg,'rb') as fi:\n"
                @"    fo.seek(ram_off); rem=vram_sz\n"
                @"    while rem>0:\n"
                @"      b=fi.read(min(1048576,rem)); fo.write(b); rem-=len(b)\n"
                @"  if reg_out:\n"
                @"    with open(reg_out,'w',encoding='utf-8') as fr: json.dump(reg,fr,indent=2,sort_keys=True)\n"
                @"finally:\n"
                @"  if attached: subprocess.run(['/usr/bin/hdiutil','detach','-force',mnt],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
                @"  shutil.rmtree(td,ignore_errors=True)\n";

            NSTask *py = [[NSTask alloc] init];
            py.launchPath = @"/usr/bin/python3";
            py.arguments = @[
                @"-c", kRepackPy,
                activeVb,
                kernelPath ?: @"",
                gpuBundlePath ?: @"",
                kTrustRegistryPath,
                tmpRegOut,
                repackedVb
            ];
            NSPipe *errPipe = [NSPipe pipe];
            py.standardError = errPipe;
            py.standardOutput = [NSFileHandle fileHandleWithNullDevice];
            @try {
                [py launch];
                [py waitUntilExit];
                if (py.terminationStatus != 0) {
                    NSData *ed = [[errPipe fileHandleForReading] readDataToEndOfFile];
                    NSString *es = [[NSString alloc] initWithData:ed encoding:NSUTF8StringEncoding];
                    es = [es stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                    if (es.length > 160) es = [es substringFromIndex:es.length - 160];
                    errMsg = [NSString stringWithFormat:@"就地封装 vendor_boot 失败：%@", es.length ? es : @"python3/hdiutil 返回非零"];
                }
            } @catch (NSException *ex) {
                errMsg = [NSString stringWithFormat:@"启动 python3 封装失败：%@", ex.reason ?: @"异常"];
            }
        }

        if (!errMsg && [fm fileExistsAtPath:tmpRegOut]) {
            NSString *regDir = [kTrustRegistryPath stringByDeletingLastPathComponent];
            char *mkArgs[] = { "-p", (char *)regDir.fileSystemRepresentation, NULL };
            (void)runRootBinary(auth, "/bin/mkdir", mkArgs);
            char *instRegArgs[] = {
                "-m", "0644", "-o", "root", "-g", "wheel",
                (char *)tmpRegOut.fileSystemRepresentation,
                (char *)kTrustRegistryPath.fileSystemRepresentation,
                NULL
            };
            (void)runRootBinary(auth, "/usr/bin/install", instRegArgs);
        }

        [fm removeItemAtPath:workDir error:nil];

        NSString *repackedSha = nil;
        if (!errMsg) {
            NSString *hdrErr = nil;
            if (!verifyVendorBootImageHeader(repackedVb, &hdrErr)) {
                [fm removeItemAtPath:repackedVb error:nil];
                errMsg = [NSString stringWithFormat:@"安全拦截：就地封装后的 vendor_boot 结构校验失败（%@）", hdrErr ?: @"格式异常"];
            } else {
                repackedSha = [sha256OfFile(repackedVb) lowercaseString];
                if (!isValidSha256Hex(repackedSha)) {
                    errMsg = @"计算封装后 vendor_boot SHA-256 失败";
                }
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            [self.progressBar stopAnimation:nil];
            self.progressBar.indeterminate = NO;
            if (errMsg) {
                self.busy = NO;
                self.checkButton.enabled = YES;
                self.cloudBuildButton.enabled = YES;
                [self releaseAuthRef];
                self.updateButton.enabled = YES;
                self.updateButton.title = @"重试";
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = errMsg;
                [self updateMenuBarBadge:@"" detail:@"状态：就地封装失败"];
                return;
            }
            NSMutableDictionary *m = [self.manifest mutableCopy] ?: [NSMutableDictionary dictionary];
            m[@"partition"] = @"vendor_boot";
            m[@"filename"] = @"vendor_boot_repacked.img";
            self.manifest = m;
            [self flashInactiveSlotWithPath:repackedVb sha256:repackedSha];
        });
    });
}

- (void)pollFlashProgress {
    NSString *raw = otaFlashStatusRaw();
    NSString *st = @"", *slot = @"?";
    uint64_t done = 0, total = 0;
    for (NSString *tok in [raw componentsSeparatedByString:@" "]) {
        if ([tok hasPrefix:@"state="]) st = [tok substringFromIndex:6];
        else if ([tok hasPrefix:@"slot="]) slot = [[tok substringFromIndex:5] uppercaseString];
        else if ([tok hasPrefix:@"done="]) done = (uint64_t)strtoull([[tok substringFromIndex:5] UTF8String], NULL, 10);
        else if ([tok hasPrefix:@"total="]) total = (uint64_t)strtoull([[tok substringFromIndex:6] UTF8String], NULL, 10);
    }
    if (total > 0) {
        double pct = (double)done * 100.0 / (double)total;
        self.progressBar.doubleValue = pct;
        if ([st isEqualToString:@"writing"]) {
            self.updateButton.title = [NSString stringWithFormat:@"写盘 %.0f%%", pct];
            NSString *fdesc = [NSString stringWithFormat:@"正在写入备用槽位 %@… %.1f / %.1f MB",
                               slot, done / 1048576.0, total / 1048576.0];
            self.progressLabel.stringValue = fdesc;
        } else if ([st isEqualToString:@"verifying"]) {
            self.updateButton.title = [NSString stringWithFormat:@"回读 %.0f%%", pct];
            NSString *vdesc = [NSString stringWithFormat:@"正在从 UFS LUN4 回读核验 SHA-256… %.0f%%", pct];
            self.progressLabel.stringValue = vdesc;
        }
    }
}

- (void)flashInactiveSlotWithPath:(NSString *)dest sha256:(NSString *)sha256 {
    self.busy = YES;
    self.checkButton.enabled = NO;
    self.cloudBuildButton.enabled = NO;
    self.updateButton.enabled = NO;
    self.updateButton.title = @"写盘中…";
    self.progressBar.hidden = NO;
    self.progressBar.doubleValue = 0.0;
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    self.progressLabel.stringValue = @"正在写入非活动备用槽（Stage 2a）…";

    self.flashPollTimer = [NSTimer scheduledTimerWithTimeInterval:0.15
                                                           target:self
                                                         selector:@selector(pollFlashProgress)
                                                         userInfo:nil
                                                          repeats:YES];

    NSString *part = self.manifest[@"partition"] ?: @"vendor_boot";
    NSString *shaLow = [sha256 lowercaseString] ?: @"";
    NSString *stagePrefix = [userStageDir() stringByAppendingString:@"/"];
    struct stat imgSt;
    BOOL validPart = ([part isEqualToString:@"vendor_boot"] || [part isEqualToString:@"boot"]);
    BOOL validDest = ([dest hasPrefix:stagePrefix] &&
                      ![dest containsString:@":"] &&
                      ![dest containsString:@"\n"] &&
                      ![dest containsString:@"\r"] &&
                      lstat(dest.fileSystemRepresentation, &imgSt) == 0 &&
                      S_ISREG(imgSt.st_mode));
    if (!validPart || !isValidSha256Hex(shaLow) || !validDest) {
        [self.flashPollTimer invalidate];
        self.flashPollTimer = nil;
        [self releaseAuthRef];
        self.busy = NO;
        self.checkButton.enabled = YES;
        self.cloudBuildButton.enabled = YES;
        self.updateButton.enabled = YES;
        self.updateButton.title = @"重试";
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = !validPart
            ? [NSString stringWithFormat:@"安全拦截：非法目标分区 (%@)", part]
            : @"安全拦截：写盘参数或镜像路径异常";
        return;
    }
    NSString *argVal = [NSString stringWithFormat:@"kern.unixnu_ota_flash=%@:%@:%@", part, shaLow, dest];
    AuthorizationRef auth = self.authRef;
    self.authRef = NULL;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL preSyncOk = YES;
        NSString *preSyncErr = nil;

        // For UEFI (boot partition) OTA, strictly verify ANDROID! magic and pair-sync
        // active slot's healthy vendor_boot to the inactive slot BEFORE flashing boot & switching slots.
        if ([part isEqualToString:@"boot"]) {
            NSFileHandle *bfh = [NSFileHandle fileHandleForReadingAtPath:dest];
            NSData *bhead = [bfh readDataOfLength:8];
            unsigned long long bsz = [bfh seekToEndOfFile];
            [bfh closeFile];
            if (bhead.length < 8 || memcmp(bhead.bytes, "ANDROID!", 8) != 0 || bsz > (64ULL * 1024ULL * 1024ULL)) {
                preSyncOk = NO;
                preSyncErr = @"安全拦截：boot 分区仅允许合法 ANDROID! UEFI 镜像（<= 64 MiB）";
            } else if (kernelSupportsOtaDumpActive()) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.updateButton.title = @"同步中…";
                    self.progressLabel.stringValue = @"UEFI 成对保护：正在同步当前活动槽 vendor_boot 至备用槽…";
                });
                NSString *syncDir = [userStageDir() stringByAppendingPathComponent:
                                     [NSString stringWithFormat:@"uefi-sync-%@", [[NSUUID UUID] UUIDString]]];
                [[NSFileManager defaultManager] createDirectoryAtPath:syncDir
                                          withIntermediateDirectories:YES
                                                           attributes:@{NSFilePosixPermissions: @(0700)}
                                                                error:nil];
                NSString *activeVb = [syncDir stringByAppendingPathComponent:@"active_vendor_boot.img"];
                NSString *dumpArg = [NSString stringWithFormat:@"kern.unixnu_ota_dump_active=vendor_boot:%@", activeVb];
                char *dumpArgs[] = { "-w", (char *)dumpArg.UTF8String, NULL };
                OSStatus dst = runRootBinary(auth, "/usr/sbin/sysctl", dumpArgs);
                struct stat vbSt;
                if (dst != errAuthorizationSuccess ||
                    stat(activeVb.fileSystemRepresentation, &vbSt) != 0 ||
                    vbSt.st_size < (off_t)(16 * 1024 * 1024)) {
                    preSyncOk = NO;
                    preSyncErr = @"UEFI 成对保护失败：无法导出当前活动槽 vendor_boot，已中止切槽";
                } else {
                    char *cmArgs[] = { "0644", (char *)activeVb.fileSystemRepresentation, NULL };
                    (void)runRootBinary(auth, "/bin/chmod", cmArgs);
                    NSString *vbSha = [sha256OfFile(activeVb) lowercaseString] ?: @"";
                    if (!isValidSha256Hex(vbSha)) {
                        preSyncOk = NO;
                        preSyncErr = @"UEFI 成对保护失败：计算活动槽 vendor_boot SHA-256 失败";
                    } else {
                        NSString *vbFlashArg = [NSString stringWithFormat:@"kern.unixnu_ota_flash=vendor_boot:%@:%@", vbSha, activeVb];
                        char *vbFlashArgs[] = { "-w", (char *)vbFlashArg.UTF8String, NULL };
                        OSStatus vbStRes = runRootBinary(auth, "/usr/sbin/sysctl", vbFlashArgs);
                        NSString *vbStatus = otaFlashStatusRaw();
                        if (vbStRes != errAuthorizationSuccess || ![vbStatus containsString:@"state=verified"]) {
                            preSyncOk = NO;
                            preSyncErr = @"UEFI 成对保护失败：备用槽 vendor_boot 同步校验未通过，已中止";
                        }
                    }
                }
                [[NSFileManager defaultManager] removeItemAtPath:syncDir error:nil];
                if (preSyncOk) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        self.updateButton.title = @"写 UEFI…";
                        self.progressLabel.stringValue = @"✓ 备用槽 vendor_boot 已成对同步，正在写入新 UEFI 到备用 boot 槽…";
                    });
                }
            }
        }

        BOOL ok = NO;
        BOOL switched = NO;
        NSString *finalStatus = @"";
        if (preSyncOk) {
            char *args[3] = { (char *)"-w", (char *)[argVal UTF8String], NULL };
            FILE *pipe = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            OSStatus st = AuthorizationExecuteWithPrivileges(auth, "/usr/sbin/sysctl", kAuthorizationFlagDefaults, args, &pipe);
#pragma clang diagnostic pop
            if (pipe) {
                char tmp[256];
                while (fgets(tmp, sizeof(tmp), pipe) != NULL) {}
                fclose(pipe);
            }
            finalStatus = otaFlashStatusRaw();
            ok = (st == errAuthorizationSuccess && [finalStatus containsString:@"state=verified"]);
            if (ok && kernelSupportsOtaSlotCtrl()) {
                char *swArgs[3] = { (char *)"-w", (char *)"kern.unixnu_ota_slot_ctrl=switch_slot", NULL };
                FILE *swPipe = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                OSStatus swSt = AuthorizationExecuteWithPrivileges(auth, "/usr/sbin/sysctl", kAuthorizationFlagDefaults, swArgs, &swPipe);
#pragma clang diagnostic pop
                if (swPipe) {
                    char tmp[256];
                    while (fgets(tmp, sizeof(tmp), swPipe) != NULL) {}
                    fclose(swPipe);
                }
                switched = (swSt == errAuthorizationSuccess);
            }
        }
        AuthorizationFree(auth, kAuthorizationFlagDefaults);

        dispatch_async(dispatch_get_main_queue(), ^{
            [self.flashPollTimer invalidate];
            self.flashPollTimer = nil;
            self.busy = NO;
            self.checkButton.enabled = YES;
            self.cloudBuildButton.enabled = YES;
            [self refreshSlotStatus];
            if (!preSyncOk) {
                self.updateButton.title = @"重试";
                self.updateButton.enabled = YES;
                self.progressLabel.textColor = [NSColor systemRedColor];
                self.progressLabel.stringValue = preSyncErr ?: @"UEFI 成对同步失败";
                return;
            }
            if (ok && switched) {
                cleanupStagedImages();
                BOOL sOk = NO, sUnboot = NO;
                NSString *newAct = nil, *newTgt = nil;
                otaSlotSummary(&sOk, &newAct, &newTgt, &sUnboot);
                NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
                [ud setObject:sha256 forKey:@"lastFlashedSha256"];
                [ud setObject:(self.manifest[@"version"] ?: @"") forKey:@"lastFlashedVersion"];
                if ([self.manifest[@"notes"] isKindOfClass:[NSString class]]) {
                    [ud setObject:self.manifest[@"notes"] forKey:@"lastFlashedNotes"];
                }
                if (self.manifest[@"run_id"]) {
                    [ud setObject:[NSString stringWithFormat:@"%@", self.manifest[@"run_id"]] forKey:@"lastFlashedRunId"];
                }
                if (newAct.length > 0) {
                    [ud setObject:newAct forKey:@"pendingTargetSlot"];
                    [ud setObject:(self.manifest[@"version"] ?: @"OTA") forKey:@"pendingVersion"];
                }
                [ud synchronize];
                self.rollbackBanner = nil;
                self.readyToReboot = YES;
                self.checkButton.enabled = NO;
                self.cloudBuildButton.enabled = NO;
                self.progressBar.doubleValue = 100.0;
                self.updateButton.title = @"立即重新启动";
                self.updateButton.enabled = YES;
                self.progressLabel.textColor = [NSColor systemGreenColor];
                self.progressLabel.stringValue = @"✓ 已写入备用槽、核验并切槽（已清理临时镜像），请重启生效";
                [self updateMenuBarSymbol:@"arrow.clockwise.circle.fill" text:@" 待重启" detail:@"状态：更新已写入备用槽，请重启生效"];
                [self postNotification:@"UniXNU 更新已完成，请重启生效"
                                  body:@"新镜像/TrustCache 已写入备用槽位并通过 SHA-256 回读核验，请尽快重新启动平板使更新生效。"];
                NSAlert *rebootAlert = [[NSAlert alloc] init];
                rebootAlert.alertStyle = NSAlertStyleInformational;
                rebootAlert.messageText = @"更新已完成，需要重新启动生效";
                rebootAlert.informativeText = @"本次更新（内核 / UEFI / GPU / TrustCache）已写入备用槽位并完成回读校验与切槽。\n\n请点击「立即重新启动」使新版本生效；若选择「稍后重启」，可随时在主界面点击「立即重新启动」。";
                [rebootAlert addButtonWithTitle:@"立即重新启动"];
                [rebootAlert addButtonWithTitle:@"稍后重启"];
                if ([rebootAlert runModal] == NSAlertFirstButtonReturn) {
                    NSTask *rtask = [[NSTask alloc] init];
                    rtask.launchPath = @"/usr/bin/osascript";
                    rtask.arguments = @[@"-e", @"tell application \"System Events\" to restart"];
                    @try { [rtask launch]; } @catch (NSException *e) {}
                }
            } else if (ok) {
                cleanupStagedImages();
                self.progressBar.doubleValue = 100.0;
                self.updateButton.title = @"已写盘";
                self.updateButton.enabled = NO;
                self.progressLabel.textColor = [NSColor systemGreenColor];
                self.progressLabel.stringValue = @"✓ 已写入备用槽并核验通过（已清理临时镜像，未切槽）";
            } else {
                self.updateButton.title = @"重试";
                self.updateButton.enabled = YES;
                self.progressLabel.textColor = [NSColor systemRedColor];
                NSString *errMsg = [NSString stringWithFormat:@"写盘失败：%@", finalStatus.length ? finalStatus : @"sysctl 拒绝"];
                self.progressLabel.stringValue = errMsg;
            }
        });
    });
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    if (error) {
        self.busy = NO;
        self.checkButton.enabled = YES;
        self.cloudBuildButton.enabled = YES;
        self.updateButton.enabled = YES;
        self.updateButton.title = @"重试";
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"下载失败：%@", error.localizedDescription];
    }
}

// ── On-Device Local Build (Xcode Incremental Kernel Build) ──────────────────

- (NSString *)localBuildEngineScriptPath {
    NSString *res = [[NSBundle mainBundle] pathForResource:@"local-build-engine" ofType:@"py"];
    if (res.length > 0 && [[NSFileManager defaultManager] isExecutableFileAtPath:res]) {
        return res;
    }
    if (res.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:res]) {
        return res;
    }
    return nil;
}

- (NSString *)localBuildCustomXcodePath {
    return [[NSUserDefaults standardUserDefaults] stringForKey:@"localBuildXcodePath"] ?: @"";
}

- (NSInteger)localBuildJobsPref {
    return [[NSUserDefaults standardUserDefaults] integerForKey:@"localBuildJobs"];
}

- (void)releaseLocalBuildSleepAssertion {
    if (self.localBuildSleepAssertion != 0) {
        IOPMAssertionRelease(self.localBuildSleepAssertion);
        self.localBuildSleepAssertion = 0;
    }
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    if (self.localBuildTask && self.localBuildTask.isRunning) {
        pid_t pid = self.localBuildTask.processIdentifier;
        [self.localBuildTask terminate];
        if (pid > 1) kill(-pid, SIGTERM);
    }
    [self releaseLocalBuildSleepAssertion];
}

- (void)probeLocalBuildWithCompletion:(void (^)(NSDictionary * _Nullable info, NSString * _Nullable err))done {
    NSString *script = [self localBuildEngineScriptPath];
    if (!script.length) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (done) done(nil, @"App 包内缺少 local-build-engine.py，请重新编译安装 UniXNU Updater");
        });
        return;
    }
    NSString *xcodePath = [self localBuildCustomXcodePath];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSTask *t = [[NSTask alloc] init];
        t.launchPath = @"/usr/bin/python3";
        NSMutableArray<NSString *> *args = [NSMutableArray arrayWithObject:script];
        if (xcodePath.length > 0) {
            [args addObject:@"--xcode-path"];
            [args addObject:xcodePath];
        }
        [args addObject:@"probe"];
        t.arguments = args;
        NSPipe *outP = [NSPipe pipe];
        NSPipe *errP = [NSPipe pipe];
        t.standardOutput = outP;
        t.standardError = errP;
        NSDictionary *parsed = nil;
        NSString *errMsg = nil;
        @try {
            [t launch];
            NSData *outData = [[outP fileHandleForReading] readDataToEndOfFile];
            NSData *errData = [[errP fileHandleForReading] readDataToEndOfFile];
            [t waitUntilExit];
            if (t.terminationStatus == 0 && outData.length > 0) {
                id obj = [NSJSONSerialization JSONObjectWithData:outData options:0 error:nil];
                if ([obj isKindOfClass:[NSDictionary class]]) {
                    parsed = obj;
                } else {
                    errMsg = @"解析本机环境探测结果失败";
                }
            } else {
                NSString *es = [[NSString alloc] initWithData:errData encoding:NSUTF8StringEncoding];
                es = [es stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                errMsg = es.length ? es : [NSString stringWithFormat:@"本机环境探测失败 (rc=%d)", t.terminationStatus];
            }
        } @catch (NSException *ex) {
            errMsg = ex.reason ?: @"启动本机探测脚本异常";
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (parsed) self.localBuildProbeJson = parsed;
            if (done) done(parsed, errMsg);
        });
    });
}

- (void)restorePreviousChannel {
    NSInteger prev = (self.lastChannelIndex >= 0 && self.lastChannelIndex <= 2) ? self.lastChannelIndex : 1;
    if (!self.localChannelUnlocked && prev == 0) prev = 1;
    [self.channelPopup selectItemAtIndex:prev];
    [[NSUserDefaults standardUserDefaults] setInteger:prev forKey:@"otaChannelIndex"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [self updateChannelUI];
}

- (void)chooseCustomXcodeAppWithCompletion:(void (^)(BOOL picked))done {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.title = @"选择已安装的 Xcode.app（支持官网 .xip / 自定义目录 / 外置盘）";
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = YES;
    panel.allowsMultipleSelection = NO;
    panel.treatsFilePackagesAsDirectories = NO;
    panel.directoryURL = [NSURL fileURLWithPath:@"/Applications"];
    if ([panel runModal] == NSModalResponseOK && panel.URL.path.length > 0) {
        [[NSUserDefaults standardUserDefaults] setObject:panel.URL.path forKey:@"localBuildXcodePath"];
        [[NSUserDefaults standardUserDefaults] synchronize];
        if (done) done(YES);
    } else {
        if (done) done(NO);
    }
}

- (void)closeLocalBuildSetupSheet {
    if (self.localBuildSetupSheet) {
        [self.window endSheet:self.localBuildSetupSheet];
        self.localBuildSetupSheet = nil;
    }
}

- (IBAction)localBuildSetupCancel:(id)sender {
    [self closeLocalBuildSetupSheet];
    [self restorePreviousChannel];
}

- (IBAction)localBuildSetupConfirmDownload:(id)sender {
    [self closeLocalBuildSetupSheet];
    self.lastChannelIndex = 3;
    [[NSUserDefaults standardUserDefaults] setInteger:3 forKey:@"otaChannelIndex"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [self updateChannelUI];
    [self startLocalBuildAction:@"prepare" cleanBuild:NO];
}

- (IBAction)localBuildSetupPickXcode:(id)sender {
    [self closeLocalBuildSetupSheet];
    [self chooseCustomXcodeAppWithCompletion:^(BOOL picked) {
        if (picked) {
            [self handleSwitchToLocalBuildChannel];
        } else {
            [self restorePreviousChannel];
        }
    }];
}

- (IBAction)localBuildSetupOpenXcodeDownload:(id)sender {
    [self closeLocalBuildSetupSheet];
    [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://developer.apple.com/download/all/"]];
    [self restorePreviousChannel];
}

- (IBAction)localBuildSetupOpenHomebrew:(id)sender {
    [self closeLocalBuildSetupSheet];
    [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"https://brew.sh"]];
    [self restorePreviousChannel];
}

- (void)presentLocalBuildSetupSheetWithInfo:(NSDictionary *)info {
    [self closeLocalBuildSetupSheet];

    NSDictionary *xc = [info[@"xcode"] isKindOfClass:[NSDictionary class]] ? info[@"xcode"] : @{};
    BOOL xcFound = [xc[@"found"] boolValue];
    BOOL brewFound = [info[@"brew_found"] boolValue];
    NSInteger totalMb = [info[@"total_download_mb"] integerValue];
    double freeGb = [info[@"disk_free_gb"] doubleValue];
    NSArray *items = [info[@"items"] isKindOfClass:[NSArray class]] ? info[@"items"] : @[];

    const CGFloat sw = 472.0;
    const CGFloat spad = 20.0;
    const CGFloat scw = sw - spad * 2.0;
    const CGFloat rowH = 34.0;
    const CGFloat listCardH = 26.0 + MAX((CGFloat)items.count, 1.0) * rowH + 6.0;
    const CGFloat envCardH = 74.0;
    const CGFloat summaryH = 34.0;
    const CGFloat sh = 112.0 + envCardH + 12.0 + listCardH + 10.0 + summaryH + 56.0;

    NSPanel *sheet = [[NSPanel alloc] initWithContentRect:NSMakeRect(0, 0, sw, sh)
                                                styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskFullSizeContentView)
                                                  backing:NSBackingStoreBuffered
                                                    defer:NO];
    sheet.titlebarAppearsTransparent = YES;
    sheet.titleVisibility = NSWindowTitleHidden;
    self.localBuildSetupSheet = sheet;

    NSVisualEffectView *vfx = [[NSVisualEffectView alloc] initWithFrame:NSMakeRect(0, 0, sw, sh)];
    vfx.material = NSVisualEffectMaterialSheet;
    vfx.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    vfx.state = NSVisualEffectStateActive;
    sheet.contentView = vfx;

    BOOL blocked = (!xcFound || !brewFound);
    NSColor *accent = blocked ? [NSColor systemOrangeColor] : [NSColor controlAccentColor];

    // 1. Hero Header
    NSBox *iconBadge = [[NSBox alloc] initWithFrame:NSMakeRect(spad, sh - 68.0, 44.0, 44.0)];
    iconBadge.boxType = NSBoxCustom;
    iconBadge.cornerRadius = 11.0;
    iconBadge.borderWidth = 0.5;
    iconBadge.borderColor = [accent colorWithAlphaComponent:0.28];
    iconBadge.fillColor = [accent colorWithAlphaComponent:0.13];
    iconBadge.contentViewMargins = NSZeroSize;
    [vfx addSubview:iconBadge];

    NSImageView *heroIcon = [[NSImageView alloc] initWithFrame:NSMakeRect(8, 8, 28, 28)];
    if (@available(macOS 11.0, *)) {
        NSString *sym = blocked ? @"exclamationmark.triangle.fill" : @"hammer.fill";
        NSImage *img = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:@"本机编译"];
        NSImageSymbolConfiguration *cfg = [NSImageSymbolConfiguration configurationWithPointSize:20 weight:NSFontWeightMedium];
        heroIcon.image = [img imageWithSymbolConfiguration:cfg];
        heroIcon.contentTintColor = accent;
    }
    [iconBadge.contentView addSubview:heroIcon];

    NSString *titleStr = !xcFound
        ? @"需要完整 Xcode 才能本机编译"
        : (!brewFound ? @"需要 Homebrew 才能安装构建工具" : @"准备本机编译环境");
    NSTextField *heroTitle = [NSTextField labelWithString:titleStr];
    heroTitle.frame = NSMakeRect(spad + 56.0, sh - 46.0, scw - 56.0, 22.0);
    heroTitle.font = [NSFont systemFontOfSize:16.0 weight:NSFontWeightBold];
    [vfx addSubview:heroTitle];

    NSString *subStr = !xcFound
        ? @"不限 App Store 安装，支持官网 .xip 或手动指定任意目录的 Xcode.app"
        : (!brewFound ? @"Homebrew 用于自动安装 cmake / ninja / llvm / erofs-utils 等构建依赖"
                      : @"首次按需拉取工具与固件并永久缓存，后续更新支持三层增量复用");
    NSTextField *heroSub = [NSTextField labelWithString:subStr];
    heroSub.frame = NSMakeRect(spad + 56.0, sh - 66.0, scw - 56.0, 16.0);
    heroSub.font = [NSFont systemFontOfSize:11.5];
    heroSub.textColor = [NSColor secondaryLabelColor];
    heroSub.lineBreakMode = NSLineBreakByTruncatingTail;
    [vfx addSubview:heroSub];

    // 2. Environment Status Card (Xcode + Homebrew)
    CGFloat envY = sh - 88.0 - envCardH;
    NSBox *envCard = makeMacOS27Card(NSMakeRect(spad, envY, scw, envCardH));
    [vfx addSubview:envCard];
    NSView *ec = envCard.contentView;

    NSString *xcVerRaw = [xc[@"version"] isKindOfClass:[NSString class]] ? xc[@"version"] : @"";
    NSString *xcVerShort = [[xcVerRaw stringByReplacingOccurrencesOfString:@"Build version " withString:@"("] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([xcVerShort containsString:@"("] && ![xcVerShort hasSuffix:@")"]) {
        xcVerShort = [xcVerShort stringByAppendingString:@")"];
    }
    NSString *xcVal = xcFound ? (xcVerShort.length ? xcVerShort : @"已识别 Xcode") : @"未检测到（需含 iPhoneOS SDK）";
    NSString *xcPath = [xc[@"app_path"] isKindOfClass:[NSString class]] ? xc[@"app_path"] : @"";
    NSString *brewVal = brewFound ? (info[@"brew_path"] ?: @"/opt/homebrew/bin/brew") : @"未安装 Homebrew";

    NSArray<NSDictionary *> *envRows = @[
        @{@"label": @"Xcode 工具链", @"val": xcVal, @"ok": @(xcFound), @"tip": xcPath},
        @{@"label": @"Homebrew", @"val": brewVal, @"ok": @(brewFound), @"tip": brewVal}
    ];
    for (NSUInteger i = 0; i < envRows.count; i++) {
        NSDictionary *row = envRows[i];
        BOOL ok = [row[@"ok"] boolValue];
        CGFloat ry = (i == 0) ? 43.0 : 10.0;

        NSImageView *stIcon = [[NSImageView alloc] initWithFrame:NSMakeRect(12, ry + 1, 16, 16)];
        if (@available(macOS 11.0, *)) {
            NSImage *si = [NSImage imageWithSystemSymbolName:(ok ? @"checkmark.circle.fill" : @"xmark.circle.fill")
                                    accessibilityDescription:nil];
            stIcon.image = si;
            stIcon.contentTintColor = ok ? [NSColor systemGreenColor] : [NSColor systemRedColor];
        }
        [ec addSubview:stIcon];

        NSTextField *kl = [NSTextField labelWithString:row[@"label"]];
        kl.frame = NSMakeRect(34, ry, 92, 18);
        kl.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
        [ec addSubview:kl];

        NSTextField *vl = [NSTextField labelWithString:row[@"val"]];
        vl.frame = NSMakeRect(128, ry, scw - 142, 18);
        vl.alignment = NSTextAlignmentRight;
        vl.font = [NSFont systemFontOfSize:12.0];
        vl.textColor = ok ? [NSColor secondaryLabelColor] : [NSColor systemRedColor];
        vl.lineBreakMode = NSLineBreakByTruncatingMiddle;
        if ([row[@"tip"] length] > 0) vl.toolTip = row[@"tip"];
        [ec addSubview:vl];

        if (i == 0) {
            [ec addSubview:makeSoftSep(NSMakeRect(14, 36.5, scw - 28, 0.5))];
        }
    }

    // 3. Download Checklist Card
    CGFloat listY = envY - 12.0 - listCardH;
    NSBox *listCard = makeMacOS27Card(NSMakeRect(spad, listY, scw, listCardH));
    [vfx addSubview:listCard];
    NSView *lc = listCard.contentView;

    NSTextField *lh = [NSTextField labelWithString:@"本次下载与缓存清单（已缓存项自动跳过）"];
    lh.frame = NSMakeRect(14, listCardH - 22.0, scw - 28.0, 15.0);
    lh.font = [NSFont systemFontOfSize:11.0 weight:NSFontWeightSemibold];
    lh.textColor = [NSColor secondaryLabelColor];
    [lc addSubview:lh];

    for (NSUInteger i = 0; i < items.count; i++) {
        NSDictionary *it = items[i];
        BOOL ready = [it[@"ready"] boolValue];
        NSInteger mb = [it[@"est_mb"] integerValue];
        NSString *itTitle = it[@"title"] ?: @"";
        CGFloat ry = listCardH - 26.0 - (CGFloat)(i + 1) * rowH + 8.0;

        NSImageView *ri = [[NSImageView alloc] initWithFrame:NSMakeRect(12, ry + 1, 16, 16)];
        if (@available(macOS 11.0, *)) {
            NSImage *sym = [NSImage imageWithSystemSymbolName:(ready ? @"checkmark.circle.fill" : @"arrow.down.circle.fill")
                                     accessibilityDescription:nil];
            ri.image = sym;
            ri.contentTintColor = ready ? [NSColor systemGreenColor] : [NSColor systemBlueColor];
        }
        [lc addSubview:ri];

        NSTextField *tl = [NSTextField labelWithString:itTitle];
        tl.frame = NSMakeRect(34, ry, scw - 116.0, 18.0);
        tl.font = [NSFont systemFontOfSize:12.0];
        tl.textColor = [NSColor labelColor];
        tl.lineBreakMode = NSLineBreakByTruncatingTail;
        tl.toolTip = itTitle;
        [lc addSubview:tl];

        NSString *badgeText = ready
            ? @"已缓存"
            : (mb >= 1024 ? [NSString stringWithFormat:@"~%.2f GB", mb / 1024.0]
                          : [NSString stringWithFormat:@"~%ld MB", (long)mb]);
        NSTextField *bl = [NSTextField labelWithString:badgeText];
        bl.frame = NSMakeRect(scw - 78.0, ry, 64.0, 18.0);
        bl.alignment = NSTextAlignmentRight;
        bl.font = [NSFont monospacedDigitSystemFontOfSize:11.5 weight:NSFontWeightMedium];
        bl.textColor = ready ? [NSColor systemGreenColor] : [NSColor systemBlueColor];
        [lc addSubview:bl];

        if (i + 1 < items.count) {
            [lc addSubview:makeSoftSep(NSMakeRect(34, ry - 7.5, scw - 48, 0.5))];
        }
    }

    // 4. Disk & Download Summary Pill
    CGFloat sumY = listY - 10.0 - summaryH;
    NSBox *sumBox = [[NSBox alloc] initWithFrame:NSMakeRect(spad, sumY, scw, summaryH)];
    sumBox.boxType = NSBoxCustom;
    sumBox.cornerRadius = 8.0;
    sumBox.borderWidth = 0.5;
    sumBox.borderColor = [[NSColor separatorColor] colorWithAlphaComponent:0.25];
    sumBox.fillColor = [[NSColor labelColor] colorWithAlphaComponent:0.04];
    sumBox.contentViewMargins = NSZeroSize;
    [vfx addSubview:sumBox];

    NSString *sumText = totalMb > 0
        ? [NSString stringWithFormat:@"预计下载 %.2f GB  ·  工作区约占 12–15 GB  ·  当前可用 %.1f GB", totalMb / 1024.0, freeGb]
        : [NSString stringWithFormat:@"所需依赖已全部缓存  ·  当前磁盘可用 %.1f GB", freeGb];
    NSTextField *sumL = [NSTextField labelWithString:sumText];
    sumL.frame = NSMakeRect(12, 8, scw - 24, 17);
    sumL.alignment = NSTextAlignmentCenter;
    sumL.font = [NSFont monospacedDigitSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    sumL.textColor = [NSColor secondaryLabelColor];
    [sumBox.contentView addSubview:sumL];

    // 5. Bottom Action Bar
    NSButton *cancelBtn = [NSButton buttonWithTitle:@"取消（切回原通道）" target:self action:@selector(localBuildSetupCancel:)];
    cancelBtn.bezelStyle = NSBezelStyleRounded;
    cancelBtn.keyEquivalent = @"\033";
    cancelBtn.frame = NSMakeRect(spad, 14, 142, 28);
    [vfx addSubview:cancelBtn];

    if (!xcFound) {
        NSButton *dlBtn = [NSButton buttonWithTitle:@"官网下载 Xcode" target:self action:@selector(localBuildSetupOpenXcodeDownload:)];
        dlBtn.bezelStyle = NSBezelStyleRounded;
        dlBtn.frame = NSMakeRect(sw - spad - 254, 14, 118, 28);
        [vfx addSubview:dlBtn];

        NSButton *pickBtn = [NSButton buttonWithTitle:@"选择 Xcode.app…" target:self action:@selector(localBuildSetupPickXcode:)];
        pickBtn.bezelStyle = NSBezelStyleRounded;
        pickBtn.keyEquivalent = @"\r";
        pickBtn.frame = NSMakeRect(sw - spad - 128, 14, 128, 28);
        [vfx addSubview:pickBtn];
    } else if (!brewFound) {
        NSButton *hbBtn = [NSButton buttonWithTitle:@"打开 Homebrew 官网" target:self action:@selector(localBuildSetupOpenHomebrew:)];
        hbBtn.bezelStyle = NSBezelStyleRounded;
        hbBtn.keyEquivalent = @"\r";
        hbBtn.frame = NSMakeRect(sw - spad - 146, 14, 146, 28);
        [vfx addSubview:hbBtn];
    } else {
        NSButton *okBtn = [NSButton buttonWithTitle:@"确认下载并初始化" target:self action:@selector(localBuildSetupConfirmDownload:)];
        okBtn.bezelStyle = NSBezelStyleRounded;
        okBtn.keyEquivalent = @"\r";
        okBtn.frame = NSMakeRect(sw - spad - 140, 14, 140, 28);
        [vfx addSubview:okBtn];
    }

    [self.window beginSheet:sheet completionHandler:nil];
}

- (void)handleSwitchToLocalBuildChannel {
    [self.spinner startAnimation:nil];
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    self.progressLabel.stringValue = @"正在检测本机 Xcode、Homebrew 工具与本地源码缓存…";
    [self probeLocalBuildWithCompletion:^(NSDictionary * _Nullable info, NSString * _Nullable err) {
        [self.spinner stopAnimation:nil];
        if (!info) {
            [self restorePreviousChannel];
            NSAlert *a = [[NSAlert alloc] init];
            a.alertStyle = NSAlertStyleWarning;
            a.messageText = @"无法初始化本机编译通道";
            a.informativeText = err ?: @"未知错误";
            [a runModal];
            return;
        }
        NSDictionary *xc = [info[@"xcode"] isKindOfClass:[NSDictionary class]] ? info[@"xcode"] : @{};
        BOOL xcFound = [xc[@"found"] boolValue];
        BOOL brewFound = [info[@"brew_found"] boolValue];
        BOOL needsDl = [info[@"needs_download"] boolValue];

        if (xcFound && brewFound && !needsDl) {
            self.lastChannelIndex = 3;
            [[NSUserDefaults standardUserDefaults] setInteger:3 forKey:@"otaChannelIndex"];
            [[NSUserDefaults standardUserDefaults] synchronize];
            [self updateChannelUI];
            [self checkLocalBuildStatusInteractive:YES];
            return;
        }

        [self presentLocalBuildSetupSheetWithInfo:info];
    }];
}

- (void)checkLocalBuildStatusInteractive:(BOOL)interactive {
    [self.spinner startAnimation:nil];
    [self probeLocalBuildWithCompletion:^(NSDictionary * _Nullable info, NSString * _Nullable err) {
        [self.spinner stopAnimation:nil];
        if (![self isLocalBuildChannelSelected]) return;
        if (!info) {
            self.updateTitle.stringValue = @"本机编译环境检测失败";
            self.updateSize.stringValue = err ?: @"请检查脚本与权限";
            self.updateButton.title = @"重试";
            self.updateButton.enabled = NO;
            return;
        }
        NSDictionary *xc = [info[@"xcode"] isKindOfClass:[NSDictionary class]] ? info[@"xcode"] : @{};
        BOOL xcFound = [xc[@"found"] boolValue];
        BOOL brewFound = [info[@"brew_found"] boolValue];
        BOOL needsDl = [info[@"needs_download"] boolValue];
        NSString *devSha = [info[@"device_sha"] isKindOfClass:[NSString class]] ? info[@"device_sha"] : @"";
        NSString *coreSha = [info[@"core_sha"] isKindOfClass:[NSString class]] ? info[@"core_sha"] : @"";
        double usedMb = [info[@"workspace_used_mb"] doubleValue];
        double freeGb = [info[@"disk_free_gb"] doubleValue];
        NSDictionary *lastB = [info[@"last_build"] isKindOfClass:[NSDictionary class]] ? info[@"last_build"] : @{};
        NSString *lastKPath = [lastB[@"kernel_path"] isKindOfClass:[NSString class]] ? lastB[@"kernel_path"] : @"";
        NSString *lastKSha = [lastB[@"kernel_sha256"] isKindOfClass:[NSString class]] ? lastB[@"kernel_sha256"] : @"";
        BOOL hasBuiltKernel = (lastKPath.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:lastKPath]);

        if (hasBuiltKernel && !self.localBuildArtifactPath.length) {
            self.localBuildArtifactPath = lastKPath;
            self.localBuildArtifactSha256 = lastKSha;
            self.localBuildArtifactVer = [NSString stringWithFormat:@"local-%@", lastB[@"device_sha"] ?: @"xcode"];
        }

        self.progressBar.hidden = YES;
        if (!xcFound || !brewFound) {
            self.updateTitle.stringValue = !xcFound ? @"本机编译：缺少完整 Xcode" : @"本机编译：缺少 Homebrew";
            self.updateSize.stringValue = @"点击右侧「配置…」指定 Xcode.app 或切回云端构建";
            [self setNotesMarkdown:@"• 本机编译 16K 内核需要完整 Xcode（含 iPhoneOS SDK），不限 App Store 安装。\n• 点击「配置…」可手动选择已下载的 `Xcode.app` 路径，或切回「快更版 · Linux 云构建」（无需 Xcode）。"];
            self.updateButton.title = @"配置环境";
            self.updateButton.enabled = NO;
            self.progressLabel.textColor = [NSColor systemOrangeColor];
            self.progressLabel.stringValue = @"环境未就绪 · 请点下方「配置…」检查 Xcode 与 Homebrew";
            return;
        }

        if (needsDl) {
            NSInteger dlMb = [info[@"total_download_mb"] integerValue];
            self.updateTitle.stringValue = @"本机编译环境待初始化";
            self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · 需下载约 %.2f GB · 可用 %.1f GB",
                                           xc[@"version"] ?: @"Xcode", dlMb / 1024.0, freeGb];
            [self setNotesMarkdown:@"• 首次使用本机编译需下载构建工具、源码、IPSW 成员与小米原厂固件。\n• 下载完成后自动永久缓存，后续更新仅增量同步并快速编译。\n• 点击「本机编译」将在初始化完成后自动编译 16K 内核。"];
            self.updateButton.title = @"开始初始化";
            self.updateButton.enabled = YES;
            self.progressLabel.textColor = [NSColor secondaryLabelColor];
            self.progressLabel.stringValue = @"提示：也可切换通道重新查看完整下载清单";
            return;
        }

        if (self.localBuildArtifactPath.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:self.localBuildArtifactPath]) {
            self.updateTitle.stringValue = [NSString stringWithFormat:@"本机编译产物已就绪 (%@)", self.localBuildArtifactVer ?: @"local"];
            self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · 已用 %.1f GB · SHA256 %@…",
                                           xc[@"version"] ?: @"Xcode", usedMb / 1024.0,
                                           self.localBuildArtifactSha256.length >= 12 ? [self.localBuildArtifactSha256 substringToIndex:12] : @""];
            [self setNotesMarkdown:[NSString stringWithFormat:
                @"• 已在平板本机完成 16K macOS 27.3 内核编译（`%@` / core `%@`）。\n"
                @"• 点击 **「立即安装」** 将无损保留当前 `trustcache` 与 `gpuaddon`，就地重封 `vendor_boot` 并安全写入非活动备用槽。\n"
                @"• 如需重新增量编译最新版本，请点下方 **「配置…」** → 增量重新编译。",
                devSha.length ? devSha : @"main", coreSha.length ? coreSha : @"macos"]];
            self.updateButton.title = @"立即安装";
            self.updateButton.enabled = YES;
            self.progressLabel.textColor = [NSColor systemGreenColor];
            self.progressLabel.stringValue = @"✓ 本机编译产物已校验就绪（受 A/B 演练模式开关保护）";
        } else {
            self.updateTitle.stringValue = @"本机增量编译已就绪";
            self.updateSize.stringValue = [NSString stringWithFormat:@"%@ · 缓存 %.1f GB · 本地 %@",
                                           xc[@"version"] ?: @"Xcode", usedMb / 1024.0,
                                           devSha.length ? devSha : @"main"];
            [self setNotesMarkdown:[NSString stringWithFormat:
                @"• 本地分支与云端完全一致：`TongHuaQWQ/UniXNU-uke-macOS@main` + `TongHuaQWQ/UniXNU@macos`。\n"
                @"• 大体积依赖（Apple 参考 / IPSW / 小米固件）均已本地缓存，本次点击 **「本机编译」** 将仅增量同步代码并编译 16K 内核。\n"
                @"• 当前本地源码：`%@` · 核心：`%@`（正在对比远端最新提交…）。",
                devSha.length ? devSha : @"-", coreSha.length ? coreSha : @"-"]];
            self.updateButton.title = @"本机编译";
            self.updateButton.enabled = YES;
            self.progressLabel.textColor = [NSColor secondaryLabelColor];
            self.progressLabel.stringValue = @"就绪 · 点击「本机编译」开始增量构建 16K 内核";
        }

        // Non-blocking remote commit comparison (public GitHub API, no PAT required)
        if (devSha.length > 0) {
            NSString *shaUrl = [NSString stringWithFormat:@"https://api.github.com/repos/%@/commits/main", [self ghUpstreamRepo]];
            NSMutableURLRequest *req = [self githubRequest:shaUrl method:@"GET" pat:@""];
            [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *rerr) {
                if (rerr || !data) return;
                NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                NSString *rsha = [j[@"sha"] isKindOfClass:[NSString class]] ? j[@"sha"] : @"";
                if (rsha.length < 7) return;
                NSString *r7 = [rsha substringToIndex:7];
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (![self isLocalBuildChannelSelected] || self.localBuildRunning) return;
                    if (![rsha hasPrefix:devSha]) {
                        self.progressLabel.textColor = [NSColor systemBlueColor];
                        self.progressLabel.stringValue = [NSString stringWithFormat:@"发现上游新提交 (%@ → %@)，点击「本机编译」即可增量更新", devSha, r7];
                    } else if (interactive && !self.localBuildArtifactPath.length) {
                        self.progressLabel.textColor = [NSColor secondaryLabelColor];
                        self.progressLabel.stringValue = [NSString stringWithFormat:@"本地源码已与上游最新提交 (%@) 同步，可直接本机编译", r7];
                    }
                });
            }] resume];
        }
    }];
}

- (void)handleLocalBuildStdoutLine:(NSString *)line {
    if ([line hasPrefix:@"@@LOG "]) {
        self.localBuildLogPath = [[line substringFromIndex:6] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        [self updateChannelUI];
        return;
    }
    if ([line hasPrefix:@"@@STAGE "]) {
        NSString *rest = [line substringFromIndex:8];
        self.updateTitle.stringValue = [NSString stringWithFormat:@"本机编译 · %@", rest];
        [self updateMenuBarSymbol:@"hammer" text:@" 本机" detail:[NSString stringWithFormat:@"本机编译: %@", rest]];
        return;
    }
    if ([line hasPrefix:@"@@PCT "]) {
        double pct = [[line substringFromIndex:6] doubleValue];
        if (pct < 0) {
            self.progressBar.indeterminate = YES;
            [self.progressBar startAnimation:nil];
        } else {
            [self.progressBar stopAnimation:nil];
            self.progressBar.indeterminate = NO;
            self.progressBar.doubleValue = MIN(100.0, MAX(0.0, pct));
            [self updateMenuBarSymbol:@"hammer"
                                 text:[NSString stringWithFormat:@" %.0f%%", pct]
                               detail:[NSString stringWithFormat:@"本机编译 %.0f%%: %@", pct, self.progressLabel.stringValue]];
        }
        return;
    }
    if ([line hasPrefix:@"@@DETAIL "]) {
        NSString *det = [line substringFromIndex:9];
        self.progressLabel.textColor = [NSColor systemOrangeColor];
        self.progressLabel.stringValue = det;
        return;
    }
    if ([line hasPrefix:@"@@ARTIFACT "]) {
        NSArray<NSString *> *parts = [[line substringFromIndex:11] componentsSeparatedByString:@" "];
        if (parts.count >= 2) {
            self.localBuildArtifactPath = parts[0];
            self.localBuildArtifactSha256 = parts[1];
            self.localBuildArtifactVer = (parts.count >= 3 && parts[2].length)
                ? [NSString stringWithFormat:@"local-%@", parts[2]]
                : @"local-xcode";
        }
        return;
    }
    if ([line hasPrefix:@"@@ERROR "]) {
        NSString *emsg = [line substringFromIndex:8];
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"本机编译出错：%@", emsg];
        return;
    }
}

- (void)startLocalBuildAction:(NSString *)action cleanBuild:(BOOL)cleanBuild {
    if (self.localBuildRunning || self.busy) return;
    NSString *script = [self localBuildEngineScriptPath];
    if (!script.length) {
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = @"未找到 local-build-engine.py";
        return;
    }

    self.localBuildRunning = YES;
    self.localBuildCancelled = NO;
    self.localBuildArtifactPath = nil;
    self.localBuildArtifactSha256 = nil;
    self.localBuildArtifactVer = nil;
    self.localBuildLineBuf = [NSMutableString string];
    self.checkButton.enabled = NO;
    self.updateButton.title = @"取消编译";
    self.updateButton.enabled = YES;
    self.progressBar.hidden = NO;
    self.progressBar.indeterminate = YES;
    [self.progressBar startAnimation:nil];
    self.progressLabel.textColor = [NSColor systemOrangeColor];
    self.progressLabel.stringValue = [action isEqualToString:@"prepare"]
        ? @"正在下载并初始化本机编译环境（可随时取消）…"
        : @"正在启动本机 Xcode 增量编译（可随时取消）…";
    [self updateChannelUI];

    // Prevent sleep while downloading / compiling
    [self releaseLocalBuildSleepAssertion];
    IOPMAssertionID aid = 0;
    if (IOPMAssertionCreateWithName(kIOPMAssertionTypePreventUserIdleSystemSleep,
                                    kIOPMAssertionLevelOn,
                                    CFSTR("UniXNU Updater Local Kernel Build"),
                                    &aid) == kIOReturnSuccess) {
        self.localBuildSleepAssertion = aid;
    }

    NSTask *task = [[NSTask alloc] init];
    task.launchPath = @"/usr/bin/python3";
    NSMutableArray<NSString *> *args = [NSMutableArray arrayWithObject:script];
    NSString *xcodePath = [self localBuildCustomXcodePath];
    if (xcodePath.length > 0) {
        [args addObject:@"--xcode-path"];
        [args addObject:xcodePath];
    }
    [args addObject:action];
    if ([action isEqualToString:@"build"]) {
        NSInteger jobs = [self localBuildJobsPref];
        if (jobs > 0) {
            [args addObject:@"--jobs"];
            [args addObject:[NSString stringWithFormat:@"%ld", (long)jobs]];
        }
        if (cleanBuild) {
            [args addObject:@"--clean-build"];
        }
    }
    task.arguments = args;

    NSPipe *pipe = [NSPipe pipe];
    task.standardOutput = pipe;
    task.standardError = pipe;
    self.localBuildTask = task;
    self.localBuildPipe = pipe;

    __weak typeof(self) weakSelf = self;
    pipe.fileHandleForReading.readabilityHandler = ^(NSFileHandle *fh) {
        NSData *d = [fh availableData];
        if (d.length == 0) return;
        NSString *chunk = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (!chunk.length) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(self) s = weakSelf;
            if (!s) return;
            [s.localBuildLineBuf appendString:chunk];
            NSRange nl;
            while ((nl = [s.localBuildLineBuf rangeOfString:@"\n"]).location != NSNotFound) {
                NSString *line = [s.localBuildLineBuf substringToIndex:nl.location];
                [s.localBuildLineBuf deleteCharactersInRange:NSMakeRange(0, nl.location + 1)];
                line = [line stringByTrimmingCharactersInSet:[NSCharacterSet newlineCharacterSet]];
                if (line.length > 0) {
                    [s handleLocalBuildStdoutLine:line];
                }
            }
        });
    };

    BOOL isPrepare = [action isEqualToString:@"prepare"];
    task.terminationHandler = ^(NSTask *t) {
        int rc = t.terminationStatus;
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(self) s = weakSelf;
            if (!s) return;
            s.localBuildPipe.fileHandleForReading.readabilityHandler = nil;
            s.localBuildPipe = nil;
            s.localBuildTask = nil;
            s.localBuildRunning = NO;
            [s releaseLocalBuildSleepAssertion];
            [s.progressBar stopAnimation:nil];
            s.progressBar.indeterminate = NO;
            s.checkButton.enabled = YES;
            [s updateChannelUI];

            if (s.localBuildCancelled) {
                s.progressBar.hidden = YES;
                s.progressLabel.textColor = [NSColor secondaryLabelColor];
                s.progressLabel.stringValue = @"已取消本机编译（已下载的缓存已保留，下次自动复用）";
                [s updateMenuBarBadge:@"" detail:@"状态：已取消本机编译"];
                [s checkLocalBuildStatusInteractive:NO];
                return;
            }

            if (rc == 0) {
                s.progressBar.doubleValue = 100.0;
                if (isPrepare) {
                    [s updateMenuBarBadge:@"" detail:@"状态：本机编译环境初始化完成"];
                    [s postNotification:@"UniXNU 本机编译环境就绪" body:@"已完成工具、源码与固件缓存，现在可以开始增量编译 16K 内核。"];
                    [s checkLocalBuildStatusInteractive:YES];
                } else if (s.localBuildArtifactPath.length > 0) {
                    NSString *hdrErr = nil;
                    if (!verifyArm64MachOHeader(s.localBuildArtifactPath, &hdrErr)) {
                        s.localBuildArtifactPath = nil;
                        s.progressLabel.textColor = [NSColor systemRedColor];
                        s.progressLabel.stringValue = [NSString stringWithFormat:@"产物 Mach-O 校验失败：%@", hdrErr ?: @"格式异常"];
                        s.updateButton.title = @"重新编译";
                        s.updateButton.enabled = YES;
                        return;
                    }
                    [s updateMenuBarSymbol:@"checkmark.circle" text:@" 就绪" detail:@"本机编译 16K 内核已完成，可立即安装"];
                    [s postNotification:@"UniXNU 本机编译完成" body:@"16K macOS 27.3 内核已编译校验通过，打开更新器即可无损重封并写入备用槽。"];
                    [s checkLocalBuildStatusInteractive:NO];
                } else {
                    [s checkLocalBuildStatusInteractive:YES];
                }
            } else {
                s.progressBar.hidden = YES;
                s.updateButton.title = @"重试编译";
                s.updateButton.enabled = YES;
                if (s.progressLabel.textColor != [NSColor systemRedColor]) {
                    s.progressLabel.textColor = [NSColor systemRedColor];
                    s.progressLabel.stringValue = [NSString stringWithFormat:@"本机编译失败 (exit=%d)，点击「查看日志」排查详情", rc];
                }
                [s updateMenuBarSymbol:@"exclamationmark.triangle" text:@"" detail:@"状态：本机编译失败"];
            }
        });
    };

    @try {
        [task launch];
    } @catch (NSException *ex) {
        self.localBuildRunning = NO;
        [self releaseLocalBuildSleepAssertion];
        self.checkButton.enabled = YES;
        self.updateButton.title = @"重试";
        self.updateButton.enabled = YES;
        self.progressBar.hidden = YES;
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"启动本机编译失败：%@", ex.reason ?: @"未知异常"];
    }
}

- (void)cancelLocalBuild {
    if (!self.localBuildRunning || !self.localBuildTask) return;
    self.localBuildCancelled = YES;
    self.updateButton.enabled = NO;
    self.updateButton.title = @"正在取消…";
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    self.progressLabel.stringValue = @"正在中止本机编译子进程…";
    pid_t pid = self.localBuildTask.processIdentifier;
    [self.localBuildTask terminate];
    if (pid > 1) {
        kill(-pid, SIGTERM);
    }
}

- (void)installLocalBuiltKernel {
    if (self.busy || self.localBuildRunning) return;
    NSString *kpath = self.localBuildArtifactPath;
    NSString *ksha = self.localBuildArtifactSha256 ?: @"";
    if (!kpath.length || ![[NSFileManager defaultManager] fileExistsAtPath:kpath]) {
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = @"本机编译产物不存在，请重新编译";
        return;
    }
    NSString *hdrErr = nil;
    if (!verifyArm64MachOHeader(kpath, &hdrErr)) {
        self.progressLabel.textColor = [NSColor systemRedColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"安全拦截：kernel.macho 结构异常 (%@)", hdrErr ?: @"invalid"];
        return;
    }

    if (self.dryRunSwitch.state == NSControlStateValueOn || !kernelSupportsOtaFlash() || !kernelSupportsOtaDumpActive()) {
        self.progressBar.hidden = NO;
        self.progressBar.doubleValue = 100.0;
        self.progressLabel.textColor = [NSColor systemGreenColor];
        self.progressLabel.stringValue = [NSString stringWithFormat:@"✓ 本机编译 kernel.macho 校验通过（演练模式，关闭演练开关可写入备用槽）"];
        [self updateMenuBarBadge:@"" detail:@"状态：本机产物已校验（演练模式）"];
        return;
    }

    BOOL ok = NO, tgtUnboot = NO;
    NSString *act = @"a", *tgt = @"b";
    otaSlotSummary(&ok, &act, &tgt, &tgtUnboot);
    if (!act.length) act = @"a";
    if (!tgt.length) tgt = @"b";
    NSAlert *alert = [[NSAlert alloc] init];
    alert.alertStyle = NSAlertStyleInformational;
    alert.messageText = [NSString stringWithFormat:@"即将安装本机编译内核到备用槽位 %@", [tgt uppercaseString]];
    alert.informativeText = [NSString stringWithFormat:
        @"• 将从当前活动槽位 %@ 读取 vendor_boot，无损保留现役 TrustCache 与 GPU 驱动，就地替换为本机编译的 16K 内核并写入备用槽 %@。\n\n"
        @"• 若新内核无法启动，连续重启 4 次将自动回滚至原健康槽位 %@。",
        [act uppercaseString], [tgt uppercaseString], [act uppercaseString]];
    [alert addButtonWithTitle:@"继续安装"];
    [alert addButtonWithTitle:@"取消"];
    if ([alert runModal] != NSAlertFirstButtonReturn) return;

    [self releaseAuthRef];
    self.updateButton.enabled = NO;
    self.progressLabel.textColor = [NSColor secondaryLabelColor];
    self.progressLabel.stringValue = @"等待管理员密码授权…";

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        AuthorizationRef authRef = NULL;
        OSStatus st = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &authRef);
        if (st == errAuthorizationSuccess && authRef) {
            AuthorizationItem right = { kAuthorizationRightExecute, 0, NULL, 0 };
            AuthorizationRights rights = { 1, &right };
            const char *prompt = "UniXNU 更新器需要管理员密码以封装并写入本机编译的 16K 内核。";
            AuthorizationItem envItem = { kAuthorizationEnvironmentPrompt, strlen(prompt), (void *)prompt, 0 };
            AuthorizationEnvironment env = { 1, &envItem };
            AuthorizationFlags flags = kAuthorizationFlagDefaults |
                                       kAuthorizationFlagInteractionAllowed |
                                       kAuthorizationFlagExtendRights |
                                       kAuthorizationFlagPreAuthorize;
            st = AuthorizationCopyRights(authRef, &rights, &env, flags, NULL);
            if (st != errAuthorizationSuccess) {
                AuthorizationFree(authRef, kAuthorizationFlagDefaults);
                authRef = NULL;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (st != errAuthorizationSuccess || !authRef) {
                self.updateButton.enabled = YES;
                self.progressLabel.textColor = [NSColor secondaryLabelColor];
                self.progressLabel.stringValue = (st == errAuthorizationCanceled)
                    ? @"已取消密码授权"
                    : [NSString stringWithFormat:@"授权未通过 (err=%d)", (int)st];
                return;
            }
            self.authRef = authRef;
            self.manifest = @{
                @"version": self.localBuildArtifactVer ?: @"local-xcode",
                @"sha256": ksha,
                @"notes": @"本机 Xcode 增量编译 16K macOS 27.3 内核",
                @"is_kernel_min": @YES,
                @"partition": @"vendor_boot"
            };
            [self repackActiveVendorBootWithKernelPath:kpath gpuBundlePath:nil];
        });
    });
}

- (void)runLocalBuildCleanMode:(NSString *)mode {
    NSString *script = [self localBuildEngineScriptPath];
    if (!script.length) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSTask *t = [[NSTask alloc] init];
        t.launchPath = @"/usr/bin/python3";
        t.arguments = @[script, @"clean", @"--mode", mode ?: @"intermediates"];
        @try { [t launch]; [t waitUntilExit]; } @catch (NSException *e) {}
        dispatch_async(dispatch_get_main_queue(), ^{
            self.localBuildArtifactPath = nil;
            self.localBuildArtifactSha256 = nil;
            self.localBuildArtifactVer = nil;
            self.progressLabel.textColor = [NSColor secondaryLabelColor];
            self.progressLabel.stringValue = [mode isEqualToString:@"all"]
                ? @"已清空全部本地构建工作区与下载缓存"
                : @"已清理编译中间产物（保留源码、IPSW 与小米固件缓存）";
            [self checkLocalBuildStatusInteractive:NO];
        });
    });
}

- (IBAction)openLocalBuildConfig:(id)sender {
    NSDictionary *info = self.localBuildProbeJson ?: @{};
    NSDictionary *xc = [info[@"xcode"] isKindOfClass:[NSDictionary class]] ? info[@"xcode"] : @{};
    NSString *xcDesc = [xc[@"found"] boolValue]
        ? [NSString stringWithFormat:@"%@ (%@)", xc[@"version"] ?: @"Xcode", xc[@"app_path"] ?: @""]
        : @"未检测到完整 Xcode";
    double usedMb = [info[@"workspace_used_mb"] doubleValue];
    NSInteger recJobs = [info[@"recommended_jobs"] integerValue] ?: 4;
    NSInteger curJobs = [self localBuildJobsPref];

    NSAlert *alert = [[NSAlert alloc] init];
    alert.alertStyle = NSAlertStyleInformational;
    alert.messageText = @"本机编译（Xcode）配置与缓存管理";
    alert.informativeText = [NSString stringWithFormat:
        @"• 当前识别 Xcode：%@\n"
        @"• 本地工作区占用：%.1f MB（源码 + IPSW + 固件 + 编译缓存）\n"
        @"• 并发线程设置：%@",
        xcDesc, usedMb,
        curJobs > 0 ? [NSString stringWithFormat:@"-j%ld（自定义）", (long)curJobs]
                    : [NSString stringWithFormat:@"自动推荐 (-j%ld，防 8G 内存 OOM)", (long)recJobs]];

    NSView *acc = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 380, 62)];
    NSTextField *jL = [NSTextField labelWithString:@"编译并发线程："];
    jL.frame = NSMakeRect(0, 36, 100, 18);
    jL.font = [NSFont systemFontOfSize:12.0];
    [acc addSubview:jL];

    NSPopUpButton *jPop = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(104, 32, 270, 24) pullsDown:NO];
    [jPop addItemsWithTitles:@[
        [NSString stringWithFormat:@"自动推荐 (-j%ld，防内存溢出)", (long)recJobs],
        @"保守模式 (-j2，后台更流畅)",
        @"均衡模式 (-j4，8 GB 机型推荐)",
        @"高性能模式 (-j6，12 GB 机型推荐)"
    ]];
    if (curJobs == 2) [jPop selectItemAtIndex:1];
    else if (curJobs == 4) [jPop selectItemAtIndex:2];
    else if (curJobs == 6) [jPop selectItemAtIndex:3];
    else [jPop selectItemAtIndex:0];
    [acc addSubview:jPop];

    NSTextField *hint = [NSTextField labelWithString:@"提示：不限 App Store 安装 Xcode，点下方按钮可手动指定任意目录的 Xcode.app"];
    hint.frame = NSMakeRect(0, 6, 376, 20);
    hint.font = [NSFont systemFontOfSize:10.5];
    hint.textColor = [NSColor secondaryLabelColor];
    [acc addSubview:hint];
    alert.accessoryView = acc;

    [alert addButtonWithTitle:@"保存设置"];
    [alert addButtonWithTitle:@"选择 Xcode.app…"];
    [alert addButtonWithTitle:@"增量重新编译"];
    [alert addButtonWithTitle:@"仅清编译产物"];
    [alert addButtonWithTitle:@"清空全部缓存"];
    [alert addButtonWithTitle:@"取消"];

    NSModalResponse resp = [alert runModal];
    if (resp == NSAlertFirstButtonReturn + 5) return;

    NSInteger selJobs = 0;
    if (jPop.indexOfSelectedItem == 1) selJobs = 2;
    else if (jPop.indexOfSelectedItem == 2) selJobs = 4;
    else if (jPop.indexOfSelectedItem == 3) selJobs = 6;
    [[NSUserDefaults standardUserDefaults] setInteger:selJobs forKey:@"localBuildJobs"];
    [[NSUserDefaults standardUserDefaults] synchronize];

    if (resp == NSAlertFirstButtonReturn) {
        [self checkLocalBuildStatusInteractive:NO];
    } else if (resp == NSAlertFirstButtonReturn + 1) {
        [self chooseCustomXcodeAppWithCompletion:^(BOOL picked) {
            if (picked) [self checkLocalBuildStatusInteractive:YES];
        }];
    } else if (resp == NSAlertFirstButtonReturn + 2) {
        [self startLocalBuildAction:@"build" cleanBuild:NO];
    } else if (resp == NSAlertFirstButtonReturn + 3) {
        [self runLocalBuildCleanMode:@"intermediates"];
    } else if (resp == NSAlertFirstButtonReturn + 4) {
        NSAlert *confirm = [[NSAlert alloc] init];
        confirm.alertStyle = NSAlertStyleWarning;
        confirm.messageText = @"确定清空全部本地构建缓存？";
        confirm.informativeText = @"将删除已下载的源码、Apple 参考、IPSW 成员与小米固件，下次本机编译需重新下载。";
        [confirm addButtonWithTitle:@"清空全部"];
        [confirm addButtonWithTitle:@"取消"];
        if ([confirm runModal] == NSAlertFirstButtonReturn) {
            [self runLocalBuildCleanMode:@"all"];
        }
    }
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        UniXNUUpdaterApp *delegate = [[UniXNUUpdaterApp alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
