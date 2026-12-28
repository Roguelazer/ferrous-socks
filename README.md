This is a Rust implementation of a SOCKS5 server, similar to [socksyproxy](https://github.com/easypost/socksyproxy).

[![CI](https://github.com/Roguelazer/ferrous-socks/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Roguelazer/ferrous-socks/actions/workflows/ci.yml)
[![Docker](https://badgen.net/docker/pulls/roguelazer/ferrous-socks)](https://hub.docker.com/r/roguelazer/ferrous-socks)

Features:

 - High concurrency via [tokio](https://tokio.rs/)
 - IPv4 and IPv6 support
 - Server-side DNS resolution
 - ACL functionality
 - Specifying bind addresses for outgoing IPv4 and IPv6 sessions
 - Operational statistics via a domain socket or TCP socket
 - basic SOCKS4 and SOCKS4a support (username parameter is ignored)
 - will accept any username+password authentication (and log the username)

Check out [example.toml](example.toml) for an example of what the config file looks like. You can generate the default config by running `ferrous-socks --dump-config default.toml`

> [!NOTE]
> This repository was originally hosted at [EasyPost/ferrous-socks](https://github.com/easypost/ferrous-socks), but they seem to have rug-pulled their open-source software, so the canonical host is now here at <https://github.com/Roguelazer/ferrous-socks>.

## Usage

You can build this with `cargo`, or you can use the Docker version with

```
docker pull roguelazer/ferrous-socks:latest
```

In either case, you need to pass in a config file; you can see an example at [`example.toml`](example.toml).

For Docker, this might look like

```
docker run --rm -p 1080:1080 -v /path/to/directory-containing-config/:/config roguelazer/ferrous-socks:latest ferrous-socks --config /config/config.toml
```
