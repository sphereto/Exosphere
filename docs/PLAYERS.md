# Player lists (`exosphere-players`)

`crates/exosphere-players` reads and edits the player-list files of Minecraft
servers. It is a set of pure functions: bytes in, bytes out. It never touches
files, the network or the database; the caller reads the file, calls a function
and writes the returned bytes back.

| Edition | List | File |
|---|---|---|
| Java | `JavaList::Whitelist` | `whitelist.json` |
| Java | `JavaList::Ops` | `ops.json` |
| Java | `JavaList::BannedPlayers` | `banned-players.json` |
| Java | `JavaList::BannedIps` | `banned-ips.json` (the entry's `name` is the IP address) |
| Bedrock | `BedrockList::Allowlist` | `allowlist.json` |
| Bedrock | `BedrockList::Permissions` | `permissions.json` |

Functions: `parse_java`, `add_java`, `remove_java`, `parse_bedrock`,
`add_bedrock`, `remove_bedrock`, `offline_uuid`. `add_*` and `remove_*` return
the new file content.

## Names and UUIDs

Looking up a Mojang UUID from a name needs the network and is **not** done
here. The caller passes the UUID. For a server in offline mode, `offline_uuid`
gives the UUID the server itself assigns (MD5 of `OfflinePlayer:<name>`, version
3, dashed, lowercase).

## Rules

- Empty input (0 bytes) or `[]` is an empty list. Invalid JSON, the wrong shape,
  duplicate keys inside an entry, a file over 5 MiB or more than 50,000 entries
  is `Malformed`. A UTF-8 byte order mark is accepted and dropped on write.
- Output is a JSON array with 2-space indent, no trailing newline, and the key
  order Minecraft uses. Strings are escaped as Gson does (`'`, `<`, `>`, `&`, `=`
  as `\uXXXX`). Existing entries keep their keys, including unknown ones, and
  their order; new entries are appended.
- Java names: 3 to 16 of `A-Za-z0-9_`. Java UUIDs: 36 with dashes or 32 without,
  written lowercase with dashes. Op level 1 to 4. A UUID is required for every
  Java list except `banned-ips.json`.
- Bedrock names: 1 to 32 letters (any script), ASCII digits, space, `_`, `-`; no
  leading or trailing space. XUID: 16 digits. Permission: `visitor`, `member` or
  `operator`.
- Ban entries: `created` is `yyyy-MM-dd HH:mm:ss +ZZZZ`; `expires` is `forever` or
  the same format; `source` is required; `reason` may be empty. Each is at most
  256 characters with no control characters or new lines.
- IP bans: a valid IPv4 or IPv6 address, written the way Java writes it
  (IPv6 as eight groups, IPv4-mapped as IPv4) and compared by address.
- Names compare case-insensitively. Adding an existing name (or, for UUID lists
  and Bedrock XUIDs, an existing id) is `Duplicate`; removing an absent name is
  `NotFound`.

## Bedrock notes

`allowlist.json` entries are written as `ignoresPlayerLimit` (false), `name`
and, if given, `xuid`. `permissions.json` stores only `permission` and `xuid`,
so there is no name to show: `parse_bedrock` returns the XUID as the name (or a
`name` key another tool added), and `remove_bedrock` accepts the XUID.

## Safety

Strings read from a file are returned unchanged, so a file edited by hand can
contain control characters. Escape them when showing them. Error messages are
fixed text and never repeat the input.
