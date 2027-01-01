from pathlib import Path

from sh4q.config import ConfigFileError, Sh4qConfig, load_config


def write(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


root = Path("/tmp/sh4q_config_schema_test")
root.mkdir(parents=True, exist_ok=True)

versioned = root / "versioned.yaml"
write(versioned, "schema_version: 1\nscope:\n  targets: [example.com]\n")
config = load_config(versioned)
assert config.schema_version == 1
assert config.scope.targets == ["example.com"]

legacy = root / "legacy.yaml"
write(legacy, "scope:\n  targets: [example.com]\n")
assert load_config(legacy).schema_version == 1
assert load_config(legacy).proxy is None

unsupported = root / "unsupported.yaml"
write(unsupported, "schema_version: 2\n")
try:
    load_config(unsupported)
except ConfigFileError as error:
    assert "not supported" in str(error)
else:
    raise AssertionError("unsupported config schema should be rejected")

malformed = root / "malformed.yaml"
write(malformed, "schema_version: future\n")
try:
    load_config(malformed)
except ConfigFileError as error:
    assert "must be an integer" in str(error)
else:
    raise AssertionError("malformed config schema should be rejected")

non_mapping = root / "non-mapping.yaml"
write(non_mapping, "- example.com\n")
try:
    load_config(non_mapping)
except ConfigFileError as error:
    assert "YAML mapping" in str(error)
else:
    raise AssertionError("non-mapping config should be rejected")

assert Sh4qConfig().schema_version == 1

# `logging` was removed from the schema because nothing ever read it. A file
# that still carries the old block must keep loading, with the block ignored.
assert "logging" not in Sh4qConfig.model_fields
retired_logging = root / "retired-logging.yaml"
write(retired_logging, "schema_version: 1\nlogging:\n  level: DEBUG\n  structured: false\n")
assert load_config(retired_logging).schema_version == 1

# Proxy config: defaults to None, parses valid http/https, rejects bad scheme/port.
proxy_on = root / "proxy-on.yaml"
write(proxy_on, "schema_version: 1\nproxy:\n  scheme: https\n  host: proxy.example\n  port: 3128\n  username: alice\n  password: secret\n")
config = load_config(proxy_on)
assert config.proxy is not None
assert config.proxy.scheme == "https"
assert config.proxy.host == "proxy.example"
assert config.proxy.port == 3128
assert config.proxy.username == "alice"
assert config.proxy.password == "secret"

proxy_http = root / "proxy-http.yaml"
write(proxy_http, "schema_version: 1\nproxy:\n  scheme: http\n  host: 127.0.0.1\n  port: 8080\n")
config = load_config(proxy_http)
assert config.proxy.scheme == "http"

proxy_default_none = root / "proxy-none.yaml"
write(proxy_default_none, "schema_version: 1\nscope:\n  targets: [example.com]\n")
assert load_config(proxy_default_none).proxy is None
assert Sh4qConfig().proxy is None

bad_scheme = root / "proxy-bad-scheme.yaml"
write(bad_scheme, "schema_version: 1\nproxy:\n  scheme: ftp\n  host: proxy.example\n  port: 3128\n")
try:
    load_config(bad_scheme)
except ConfigFileError:
    pass
else:
    raise AssertionError("bad proxy scheme should be rejected")

bad_port = root / "proxy-bad-port.yaml"
write(bad_port, "schema_version: 1\nproxy:\n  scheme: http\n  host: proxy.example\n  port: 99999\n")
try:
    load_config(bad_port)
except ConfigFileError:
    pass
else:
    raise AssertionError("proxy port out of range should be rejected")

print("config schema version test passed")
