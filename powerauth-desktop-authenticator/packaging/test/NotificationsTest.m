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

// Exercise the real bridge with a fake Notification Center. No alerts or permission prompts.

#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>
#include <assert.h>

static int authorizationRequests;
static void (^authorizationResult)(BOOL, NSError *);
static UNNotificationRequest *last;
static int delivered;

@interface FakeCenter : NSObject
@property(weak) id delegate;
@end
@implementation FakeCenter
+ (FakeCenter *)currentNotificationCenter { return [FakeCenter new]; }
- (void)requestAuthorizationWithOptions:(UNAuthorizationOptions)options completionHandler:(void (^)(BOOL, NSError *))handler {
    authorizationRequests++;
    assert(options == UNAuthorizationOptionAlert);
    authorizationResult = [handler copy];
}
- (void)addNotificationRequest:(UNNotificationRequest *)request withCompletionHandler:(void (^)(NSError *))handler {
    delivered++;
    last = request;
}
- (void)removeDeliveredNotificationsWithIdentifiers:(NSArray *)identifiers {
    if (last) assert([identifiers containsObject:last.identifier]);
    last = nil;
}
@end

#ifndef TEST_PACKAGE_ID
#define TEST_PACKAGE_ID "com.wultra.authenticator"
#endif

@interface FakeBundle: NSObject
@end
@implementation FakeBundle
+ (FakeBundle *)mainBundle { return [FakeBundle new]; }
- (NSString *)bundleIdentifier { return @TEST_PACKAGE_ID; }
@end

#define NSBundle FakeBundle
#define UNUserNotificationCenter FakeCenter
#import "../Notifications.m"

int main(void) {
    wultraPrepareAlerts();
    wultraPrepareAlerts();
    wultraShowAlert("Test", "Waiting");
    wultraClearAlert();
    dispatch_async(dispatch_get_main_queue(), ^{
        assert(center && center.delegate && authorizationRequests == 1 && requestingPermission && !last && !waiting);
        wultraShowAlert("First", "Obsolete");
        wultraShowAlert("Druhá", "Příliš žluťoučký kůň");
        authorizationResult(YES, nil);
        dispatch_async(dispatch_get_main_queue(), ^{
            assert(delivered == 1 && !waiting && !requestingPermission && last);
            assert([last.content.title isEqualToString:@"Druhá"] && [last.content.body isEqualToString:@"Příliš žluťoučký kůň"]);
            assert(!last.content.badge && !last.content.sound && !last.trigger);
            NSString *identifier = last.identifier;
            assert([identifier isEqualToString:@TEST_PACKAGE_ID ".pending"]);
            wultraShowAlert("Next", "Now");
            dispatch_async(dispatch_get_main_queue(), ^{
                assert([last.identifier isEqualToString:identifier] && delivered == 2);
                wultraClearAlert();
                dispatch_async(dispatch_get_main_queue(), ^{
                    assert(!last);
                    printf("Mocked authorization, dismiss, replace, UTF-8 and clear checks passed.\n");
                    exit(0);
                });
            });
        });
    });
    dispatch_main();
}
