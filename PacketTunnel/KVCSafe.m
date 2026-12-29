#import <Foundation/Foundation.h>

/// ObjC KVC that returns nil instead of throwing NSUndefinedKeyException.
id SuperVSafeValueForKeyPath(id object, NSString *keyPath) {
    if (object == nil || keyPath.length == 0) {
        return nil;
    }
    @try {
        return [object valueForKeyPath:keyPath];
    } @catch (__unused NSException *ex) {
        return nil;
    }
}

id SuperVSafeValueForKey(id object, NSString *key) {
    if (object == nil || key.length == 0) {
        return nil;
    }
    @try {
        return [object valueForKey:key];
    } @catch (__unused NSException *ex) {
        return nil;
    }
}
