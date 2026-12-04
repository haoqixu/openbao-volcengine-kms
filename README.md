# OpenBao Volcengine KMS plugin

This plugin enables OpenBao auto-unseal using Volcengine KMS. It uses the ECS instance role's temporary credentials
from IMDSv2 directly, with automatic refresh. No static AK/SK or `AssumeRole` is required.

## Prerequisites

- OpenBao **v2.6.0 or later**.
- A Volcengine KMS symmetric key. The ECS role needs `DescribeKey`, `Encrypt`, and `Decrypt` permissions on that key.
- The plugin process must reach ECS IMDSv2 and the regional KMS endpoint from every OpenBao node or pod.

## Build and configure

Build with the Go version specified in [go.mod](go.mod). For Linux on ARM, use `GOARCH=arm64` instead.

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o openbao-volcengine-kms ./cmd
shasum -a 256 openbao-volcengine-kms
```

Install the binary as `/opt/openbao/plugins/openbao-volcengine-kms` on every OpenBao instance and make it executable by
the OpenBao service user. Add these blocks to the existing server configuration:

```hcl
plugin_directory = "/opt/openbao/plugins"

plugin "kms" "volcenginekms" {
  command   = "openbao-volcengine-kms"
  sha256sum = "<64-character SHA-256 digest>"
}

seal "volcenginekms" {
  region = "cn-beijing"
  key_id = "<Volcengine KMS key ID>"
}
```

Set `region` to the key's region. Leave `ecs_role_name` unset to let the SDK discover the instance role. OpenBao loads
the plugin from this configuration; no `bao plugin register` is needed.
