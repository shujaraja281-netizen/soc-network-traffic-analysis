# Wireshark Display Filters for SOC Analysts

Type these in the filter bar. Combine with `&&` (and), `||` (or) and `!` (not).

## Start here

| Goal | Filter |
|------|--------|
| One host | `ip.addr == 172.16.1.135` |
| HTTPS connections by domain | `tls.handshake.type eq 1` |
| QUIC (HTTP/3) | `quic` or `udp.port == 443` |
| Plain web requests | `http.request` |
| DNS lookups | `dns` |
| New TCP connections (SYN, no ACK) | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |

## By service

| Service | Filter | Look for |
|---------|--------|----------|
| Web | `http.request.method == "POST"` | Uploads, form posts, unexpected destinations |
| Downloads | `http.request.uri contains ".exe"` | Executables or archives from unknown hosts |
| DNS | `dns.flags.response == 0` | Very long or random-looking names, fixed-interval repeats |
| SMB | `smb \|\| smb2` | One host reaching many hosts on 445 |
| RDP | `tcp.port == 3389` | Unexpected sources, internet-facing RDP |
| SSH | `tcp.port == 22` | Many connection attempts from one source |
| Telnet / FTP | `telnet \|\| ftp` | Plain-text credentials that should not exist |

## Identifying a host

| Detail | Filter |
|--------|--------|
| Hostname | `dhcp` or `nbns` |
| Windows user (Kerberos) | `kerberos.CNameString and !(kerberos.CNameString contains "$")` |
| MAC address | Open any packet from the host, expand the Ethernet II line |

## Useful menus

- **Statistics → Protocol Hierarchy**: what protocols make up the capture
- **Statistics → Conversations**: who talked to whom, sort by Bytes to find the busiest hosts
- **File → Export Objects → HTTP**: list files transferred over HTTP (never run them, hash them)

## Habit to build

Start with the baseline: what does normal traffic look like for this host? Then look for domains, ports and timing patterns that do not fit.
