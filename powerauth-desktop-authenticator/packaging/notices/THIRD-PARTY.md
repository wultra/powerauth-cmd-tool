# Desktop application dependencies

The runtime inventory lists the JARs and the license selected for each external dependency.
The original JARs retain their embedded notices.

- [Bouncy Castle](BouncyCastle-LICENSE.txt), [Netty HTTP Authenticator](NettyHttpAuthenticator-LICENSE.txt) and [SLF4J](SLF4J-LICENSE.txt) use MIT terms.
- [Reactive Streams](ReactiveStreams-LICENSE.txt) uses MIT-0.
- This distribution uses [JNA and JNA Platform](JNA-LICENSE.txt) under Apache 2.0. See also the [libffi notice](libffi-LICENSE.txt).

## Eclipse Public License 2.0

This distribution uses the following unmodified libraries under the [Eclipse Public License 2.0](EPL-2.0.md). Their corresponding source code is available under that license from Maven Central.

| Library | Source archive | Upstream notice |
| --- | --- | --- |
| Logback Classic 1.5.38 | [Source](https://repo.maven.apache.org/maven2/ch/qos/logback/logback-classic/1.5.38/logback-classic-1.5.38-sources.jar) | [Copyright © 1999–2026 QOS.ch](https://logback.qos.ch/license.html) |
| Logback Core 1.5.38 | [Source](https://repo.maven.apache.org/maven2/ch/qos/logback/logback-core/1.5.38/logback-core-1.5.38-sources.jar) | [Copyright © 1999–2026 QOS.ch](https://logback.qos.ch/license.html) |
| Jakarta Annotations API 3.0.0 | [Source](https://repo.maven.apache.org/maven2/jakarta/annotation/jakarta.annotation-api/3.0.0/jakarta.annotation-api-3.0.0-sources.jar) | See `META-INF/NOTICE.md` and `META-INF/LICENSE.md` inside the [Jakarta Annotations](https://github.com/jakartaee/common-annotations-api) JAR. |

The upstream notices include other licensing options. This distribution selects EPL-2.0 for all three JARs.

## Java runtime

Native packages retain the Java runtime’s licenses and notices in its `legal` directory.
