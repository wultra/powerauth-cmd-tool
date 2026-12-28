/*
 * PowerAuth Desktop Authenticator
 * Copyright 2026 Wultra s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>

// Keep a single generic alert in Notification Center. Its identifier contains no account data.
#ifndef AUTHENTICATOR_PACKAGE_ID
#define AUTHENTICATOR_PACKAGE_ID "com.wultra.authenticator"
#endif
static NSString *const AlertID = @AUTHENTICATOR_PACKAGE_ID ".pending";

@interface WultraAlertDelegate : NSObject <UNUserNotificationCenterDelegate>
@end

@implementation WultraAlertDelegate
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    completion(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList);
}
@end

// Only the main queue accesses these fields. The notification center holds its delegate weakly.
static WultraAlertDelegate *delegate;
static UNUserNotificationCenter *center;
static UNNotificationRequest *waiting;
static BOOL requestingPermission;

void wultraPrepareAlerts(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (center || ![NSBundle.mainBundle.bundleIdentifier isEqualToString:@AUTHENTICATOR_PACKAGE_ID]) return;
        center = UNUserNotificationCenter.currentNotificationCenter;
        delegate = [WultraAlertDelegate new];
        center.delegate = delegate;
        [center removeDeliveredNotificationsWithIdentifiers:@[AlertID]];
        requestingPermission = YES;
        [center requestAuthorizationWithOptions:UNAuthorizationOptionAlert
                              completionHandler:^(BOOL granted, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                requestingPermission = NO;
                if (granted && waiting) [center addNotificationRequest:waiting withCompletionHandler:nil];
                waiting = nil;
            });
        }];
    });
}

void wultraShowAlert(const char *title, const char *message) {
    // Copy the JNA strings before returning to Java. They are valid only during this call.
    @autoreleasepool {
        NSString *heading = [NSString stringWithUTF8String:title];
        NSString *body = [NSString stringWithUTF8String:message];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!center) return;
            UNMutableNotificationContent *content = [UNMutableNotificationContent new];
            content.title = heading;
            content.body = body;
            UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:AlertID
                                                                                  content:content trigger:nil];
            if (requestingPermission) waiting = request;
            else [center addNotificationRequest:request withCompletionHandler:nil];
        });
    }
}

void wultraClearAlert(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        waiting = nil;
        [center removeDeliveredNotificationsWithIdentifiers:@[AlertID]];
    });
}
