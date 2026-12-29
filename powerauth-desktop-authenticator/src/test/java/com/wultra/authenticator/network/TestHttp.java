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

package com.wultra.authenticator.network;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

/**
 * Read the actual JDK request body without a network connection or another serialization.
 *
 * @author Petr Dvorak, petr@wultra.com
 */
public final class TestHttp {
    /** Keeps request body inspection available as a static test helper. */
    private TestHttp() {}

    /** Collects the request publisher's exact bytes with a two-second timeout. */
    public static byte[] publishedBody(HttpRequest request) {
        var receiver = HttpResponse.BodySubscribers.ofByteArray();
        request.bodyPublisher()
                .orElseThrow()
                .subscribe(
                        new Flow.Subscriber<>() {
                            /** Gives the byte collector control of demand for the request body. */
                            public void onSubscribe(Flow.Subscription s) {
                                receiver.onSubscribe(s);
                            }

                            /** Adapts each request buffer to the collector's list interface. */
                            public void onNext(ByteBuffer bytes) {
                                receiver.onNext(List.of(bytes));
                            }

                            /** Signals the end of the published request body. */
                            public void onComplete() {
                                receiver.onComplete();
                            }

                            /** Propagates publishing failures to the waiting test. */
                            public void onError(Throwable error) {
                                receiver.onError(error);
                            }
                        });
        return assertDoesNotThrow(
                () -> receiver.getBody().toCompletableFuture().get(2, TimeUnit.SECONDS));
    }
}
