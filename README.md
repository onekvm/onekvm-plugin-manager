# onekvm-plugin-manager

English | [简体中文](README.zh-CN.md)

OneKVM runtime extension lifecycle manager. It installs and validates extension
IPKs, manages extension processes through the extension host, and enforces
resource, device, port, credential, and filesystem policies.

Protocol documentation is included for extension controllers, extension
logging, and the IPK layout.

## Build and test

```sh
go build ./...
go test ./...
```

The OpenEmbedded recipe remains in the `meta-onekvm` layer because packaging,
system users, trusted feed configuration, and upgrade hooks are
distribution-specific.

## License

MIT. See [LICENSE](LICENSE).
