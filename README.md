# PowerAuth Reference Client

PowerAuth Reference Client is a command-line utility used to test integration of PowerAuth software stack. It calls the PowerAuth Standard RESTful API and as a result, it acts like a dummy mobile app.

## Desktop authenticator

On JDK 21 or later, Maven also includes the [desktop authenticator](powerauth-desktop-authenticator/README.md).
Build it together with the local CMD library from the repository root.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
java -jar powerauth-desktop-authenticator/target/wultra-authenticator.jar
```

The desktop client prompts for a deployment profile. On JDK 17 the reactor builds the command-line client and its library.

## Documentation

For the most recent documentation and tutorials, please visit [PowerAuth Command Line Tool Documentation on GitHub](./docs/Readme.md) or visit [developers.wultra.com](https://developers.wultra.com/components/powerauth-cmd-tool/develop/documentation/).

# License

All sources are licensed using Apache 2.0 license, you can use them with no restriction. If you are using PowerAuth, please let us know. We will be happy to share and promote your project.
