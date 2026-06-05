# H2SlowBomb

HTTP/2 Bomb Resilience Tester for CVE-2026-49975

## Overview

HPACKloris is a defensive HTTP/2 resilience testing tool designed to help operators determine whether their infrastructure is vulnerable to the HTTP/2 Bomb attack described in CVE-2026-49975.

The tool reproduces the attack chain in a controlled and gradually escalating manner, allowing defenders to identify vulnerable frontends, reverse proxies, gateways, and web servers before attackers do.

Unlike traditional bandwidth-heavy denial-of-service tests, HPACKloris focuses on protocol-level resource exhaustion.

## How It Works

The test combines two techniques:

### 1. HPACK Amplification

A single entry is inserted into the HPACK dynamic table and then referenced thousands of times using indexed representations.

This forces the server to expand a tiny compressed payload into a very large internal header list, consuming memory and CPU resources.

### 2. Flow-Control Hold (Slowloris Style)

The client advertises:

SETTINGS_INITIAL_WINDOW_SIZE = 0

and intentionally never sends WINDOW_UPDATE frames.

As a result, the server cannot flush responses and the memory allocated during header processing remains pinned for the lifetime of the connection.

## Escalation Strategy

Instead of immediately opening a large number of connections, HPACKloris gradually increases pressure:

- Opens a small number of HTTP/2 connections
- Sends bomb streams
- Waits for resource allocation to settle
- Runs a health probe
- Measures responsiveness
- Repeats until limits are reached or degradation is detected

This approach helps determine the point at which a service becomes unstable.

## Features

- Pure Ruby implementation
- No external HTTP/2 libraries required
- Minimal HPACK implementation
- HTTP/2 frame generation and parsing
- Automatic health probing
- Gradual escalation
- Detection of GOAWAY and RST_STREAM responses
- Graceful shutdown
- Interactive ownership confirmation
- Support for custom SNI, ports and paths

## Requirements

- Ruby 3.x recommended
- OpenSSL support enabled

No additional gems are required.

## Usage

Basic test:

```bash
ruby http2_bomb_test.rb --host example.com
```

Skip ownership confirmation:

```bash
ruby http2_bomb_test.rb --host example.com --force
```

Custom parameters:

```bash
ruby http2_bomb_test.rb \
  --host example.com \
  --refs 20000 \
  --streams 10 \
  --conns-max 40
```

## Important Options

| Option | Description |
|----------|-------------|
| --host | Target host |
| --port | Target port |
| --sni | Custom SNI hostname |
| --probe-path | Path used for health checks |
| --refs | Indexed HPACK references per stream |
| --streams | Streams opened per connection |
| --conns-start | Initial connection count |
| --conns-max | Maximum concurrent connections |
| --conns-step | Escalation increment |
| --step-wait | Delay between escalation steps |
| --probe-timeout | Health probe timeout |
| --no-hold | Disable zero-window hold |
| --force | Skip ownership confirmation |

## Result Interpretation

### HELD UP

The service remained responsive throughout the test.

Possible reasons:

- Vulnerability patched
- Header count limits enforced
- HPACK protections enabled
- WAF or CDN filtering the payload

### AT RISK

The service remained online but response times degraded significantly.

This suggests resource pressure and possible susceptibility under higher load.

### VULNERABLE

The service stopped responding during the test.

This indicates successful resource exhaustion through the HTTP/2 Bomb attack chain.

## Safety Notice

This tool can cause real service degradation or downtime.

Use it only against systems that:

- You own
- You operate
- You have explicit written authorization to test

Unauthorized testing may violate laws, contracts, or acceptable use policies.

The author assumes no responsibility for misuse.

## Educational Purpose

HPACKloris is intended for:

- Security assessments
- Red team exercises
- Blue team validation
- Infrastructure hardening
- Vulnerability verification

It is not intended for unauthorized disruption of third-party systems.

## References

- CVE-2026-49975
- HTTP/2 RFC 7540
- HPACK RFC 7541
- Slowloris Denial of Service Technique
