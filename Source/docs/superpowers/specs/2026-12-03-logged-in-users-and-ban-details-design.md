# Logged-in users are not banned, ban details, row actions — design

Date: 2026-12-03 · Target: v3.5.0

## Why

A user who is already logged in over RDP gets banned at random. The Security log from the affected server
shows only successful logons (4624, logon types 3 and 7) from the user's address, with no 4625 events. The ban
comes from `BlockRDPBrutersByRdpCore131` (and its IPv6 twin). That rule counts every accepted TCP connection
(event 131), good or bad, and bans after 5 in 120 s. One RDP connect with NLA makes 2 connections, and every
network blip makes the client reconnect, so a normal session goes over the limit. After 3 such bans
(`PermaBanCount`) the user is banned **permanently**.

The admin also can't see **why** an IP is on a list or since when, and has to select a row and then find
the right button under the list.

## Goals

1. An address with a successful **Remote Desktop** login (new session or reconnect) in the last 24 hours is not counted by rules that opt in
   (connection-counting rules such as RdpCore131).
2. Each banned IP shows: when it was banned, until when (temporary only), **strikes** (how many times
   it was temp-banned) and **attempts** (matching events counted), plus which rule(s) banned it.
3. Every row has its own action buttons (whitelist, ban permanently, lift, remove).

## Non-goals

- No change to how the failed-login rules (4625, SQL, SMB, VPN, SSH, Exchange, RDWeb) count. They don't opt in by default.
- No "trust for N hours after login" across all rules.
- The Analyzer tab keeps its current logic; it only adapts to the changed list calls.
- No details back-filled for permanent bans that exist before this version (they show "unknown").

## Anti-goals (would be a failure even if it works)

- A successful login on one service excusing brute force on **another** service from the same address
  (the reason this is opt-in per rule).
- Anonymous or local logons counting as "logged in" (an attacker could otherwise produce them).
- Losing or corrupting `<Banlist>` in config.xml; an older service reading a new config.xml must still work.
- Reading the whole Security log every cycle (CPU spikes on busy servers).

## Constraints

- .NET Framework 4.7.2, legacy csproj (add every new `.cs` to `<Compile>`), C# 7.x style, `#region`s,
  `lock (_syncObject)` for shared state, logging via `ILogger.Dump`.
- Installer upgrades keep the existing config.xml, so the fix must reach existing installs without editing config.
- WCF contract: primitives, strings, arrays, `[DataContract]` DTOs only. Console compiles the contract from source.
- Light theme only, `DynamicResource` brushes, icon buttons need `ToolTip` and `AutomationProperties.Name`,
  `ThemeResourceTests` stay green.

## Approaches considered

**Successful logins**
- **A (picked):** the service reads 4624 once per scan with a filtered query and hands the rules that opt in a
  map *address → last successful login*. Low cost, scoped to marked rules.
- B: generic per-rule "unless another event from the same IP" option. Too complex for one need.
- C: trust any address for N hours after a login, for all rules. Rejected: excuses brute force on other services.

**Ban details over WCF**
- A: new call returning details, old calls kept (old console keeps working).
- **B (picked by the user):** change `GetTemporarilyBannedIPs` / `GetPermanentlyBannedIPs` to return detail DTOs.
  Less code; console and service must be updated together (the installer ships both, so a normal upgrade is fine).
  Release notes must say an older console can't talk to a 3.5 service and vice versa.

**Layout:** stacked (picked): temporary bans full width on top; permanent bans and whitelist side by side below.

## Design

### 1. Don't count addresses that logged in successfully

**Rule setting.** New per-rule element `<SkipLoggedInAddresses>true|false</SkipLoggedInAddresses>`
(`IPersistentTaskConfiguration.SkipLoggedInAddresses`, settable; `GenericIPBlockingTaskDTO.SkipLoggedInAddresses`
as `bool?`, where null from an older client means keep the current value, the same pattern as `AllowedCountries`).
- Element **missing** → defaults to **true** for tasks named `BlockRDPBrutersByRdpCore131` and
  `BlockRDPBrutersByRdpCore131_IPV6`, **false** for everything else. This is how existing installs get the fix
  without touching their config. Writing the rule (Rules tab save) writes the element explicitly.
- Shipped `config.xml`: element present and `true` on both 131 rules, `false` on the rest.
- Console Rules editor: one checkbox, "Don't count addresses that logged in successfully in the last 24 hours (Remote Desktop logins only)",
  with a hint that it is meant for rules that count connections, not failures. The new-rule wizard leaves it off.

**Reading successful logons (service, `EvlWatcher.Run`).** At the start of every scan cycle, **before** any task
gets its events, if at least one active rule has the setting on:
- Lookback = **24 hours** (fixed constant `SuccessfulLogonLookback`), decided with the user: a user who logged in hours ago must survive a network blip whose reconnects fail before a new 4624 is written. Only RDP logons are read, so the query stays small.
- Query the `Security` log with XPath, e.g.
  `*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= 86400000]] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7']]`, reverse direction. Rebuilt every cycle (no cache needed at this size).
- Keep an event only if: `LogonType` is 10 (new RDP session) or 7 (unlock/reconnect). Type 3 is **not** used: it is any network logon (SMB, WinRM, IIS), which would let one service excuse another (anti-goal), decided with the user; `IpAddress` parses as an IP; the IP is not loopback,
  unspecified or one of this machine's own addresses (private LAN addresses **are** kept, so LAN users benefit too); `TargetUserName` is not `ANONYMOUS LOGON`
  and `TargetUserSid` is not `S-1-5-7` / `S-1-0-0`. Normalise IPv4-mapped IPv6 to IPv4.
- Result: `Dictionary<IPAddress, DateTime>` of the latest successful logon per address.
- Parsing lives in a pure, testable class (`Tasks\SuccessfulLogonParser` or similar: XML string → (ip, time) or none).
- Security log missing or access denied → log once at Warning, treat the map as empty, carry on.

**Using it (`GenericIPBlockingTask`).** New property/setter giving the task the map for this cycle (set by `Run`
before `ProvideEvents`). In `OnComputeEvents`, when `SkipLoggedInAddresses` is on, a matched event from an address
with a successful logon in the last 24 hours is **not counted** (log at Verbose:
`"{Name}: ignored {ip}, it logged in successfully at {time}"`). It doesn't lift existing bans and doesn't
touch strikes.

### 2. Ban details

**What is tracked per rule (`GenericIPBlockingTask`), per address:**
- `banned at` (exists: `_blockedIPsToDate`), `until` = banned at + `LockTime`.
- `strikes` (exists: `_bannedCount`).
- `attempts` (new `_attemptCount`): when a ban is issued, add the number of matched events counted in that
  cycle (`sourceToCount[ip]`). It is cumulative across strikes, so a permanent ban shows all attempts that led to it.
  It's removed with `_bannedCount` (on `Forget` and when the IP goes permanent).
- Country-only bans: strikes unchanged (as today), attempts added.
- `CarryOverStateFrom` copies `_attemptCount` too.

New method on `IPBlockingLogTask`: `IList<BanInfo> GetBanDetails()` → (ip, bannedAt, until, strikes, attempts,
rule name) for currently blocked IPs. `GetPermaBanVictims` also returns/records the strikes and attempts of the IPs
going permanent (e.g. a `PermaBanVictim` record or a second out list) so the service can persist them.

**Permanent ban details in config.xml.** New element in `<Global>`, next to `<Banlist>`:
```xml
<BanDetails>
  <Ban Address="203.0.113.7" Since="2026-12-03T15:10:05Z" Strikes="3" Attempts="17" Rule="BlockRDPBrutersBySecurity4625" />
</BanDetails>
```
- `<Banlist>` stays the source of truth for *which* IPs are banned; `<BanDetails>` is extra info only. An IP in
  `<Banlist>` without a `<Ban>` shows unknown date/counts. A `<Ban>` for an IP not in `<Banlist>` is ignored and
  dropped on the next write. An older service ignores `<BanDetails>`.
- `Since` is written in UTC ISO 8601; the console shows local time.
- Written through the existing `ConfigFile.Save` path, in the same write as `<Banlist>` when both change.
- Sources: automatic perma ban → the rule's strikes/attempts and rule name; "Ban permanently" from the temporary
  list (single or "Ban all") → the current temp details merged across rules; manual add (typed IP) → `Since` = now,
  `Rule="manual"`, no counts. Removing a perma ban removes its `<Ban>`.

**WCF (approach B).** New `[DataContract] BannedAddressDTO` in `EvlWatcher.WCF/DTOs`:
`Address` (string), `BannedSince` (DateTime?, UTC), `BannedUntil` (DateTime?, UTC, temporary only),
`Strikes` (int?), `Attempts` (int?), `Rules` (string, comma-separated rule names).
- `GetTemporarilyBannedIPs()` and `GetPermanentlyBannedIPs()` return `BannedAddressDTO[]`.
- Temporary: one entry per IP (still excluding whitelisted and permanently banned IPs, as today). If several rules
  ban it: since = earliest, until = latest, strikes = highest, attempts = sum, rules = all names.
- Other operations keep their signatures (`SetPermanentBan(string)`, `SetPermanentBans(string[])`, ...);
  the service looks up temp details itself when moving to permanent.

### 3. Lists with details and row buttons (console)

**View models.** The three collections become row objects:
`BannedAddressRow` (Address as `IPAddress`, BannedSince/Until as local `DateTime?`, Strikes, Attempts, Rules, plus
display strings such as "unknown") for both ban lists; whitelist stays `string`. The refresh diff matches rows by
address and updates details in place (no flicker, keeps selection). `IpListSearch` matches on the address text
(and the rule name). `IAnalyzerClient.GetTemporarilyBannedIPs/GetPermanentlyBannedIPs` keep returning address
strings, mapped from the DTOs in `EvlWatcherModel`.

**Layout (stacked):**
```
[ search box .................................................. ]
┌ Temporarily banned (3) ──────────────────────────────────────────────────────┐
│ Address          Banned at         Until    Strikes Attempts Rule      [⊘][🔒][✓] │
│ 117.217.59.240   2026-12-03 15:11  16:11    1       6        RdpCore131 ⊘ 🔒 ✓ │
│ ...                                                                       │
│ [Ban all permanently]                                                     │
└───────────────────────────────────────────────────────────────────────────────┘
┌ Permanently banned (12) ─────────────────────┐ ┌ Whitelist (3) ───────────┐
│ Address  Banned at  Strikes Attempts Rule [✓][✕]│ │ Pattern          [✕]     │
│ ...                                           │ │ 192.168.*         ✕      │
│ [ IP to ban ............ ] [+]                │ │ [ pattern ...... ] [+]   │
└───────────────────────────────────────────────┘ └──────────────────────────┘
```
- `ListView` with `GridView` columns, styled through the theme (add implicit styles for `GridViewColumnHeader`
  etc. to `Themes/Light.xaml` if missing). Dates as `yyyy-MM-dd HH:mm` local time; "until" as time only when today.
  Empty values show "unknown" (permanent) or "–".
- Row buttons (`IconButtonStyle`, `CommandParameter="{Binding}"`, commands on the main view model):
  - Temporary: **Lift** (CancelIcon, `RemoveTemporaryBan`), **Ban permanently** (LockIcon), **Whitelist** (UnlockIcon:
    adds the exact IP to the whitelist; the service already drops whitelisted IPs from both ban lists on the next push).
  - Permanent: **Whitelist** (UnlockIcon: removes the perma ban, then adds the IP to the whitelist), **Remove** (CancelIcon).
  - Whitelist: **Remove** (CancelIcon).
  - Each has a ToolTip and an `AutomationProperties.Name` that includes the address.
- The old select-then-click icon buttons below the lists are removed. "Ban all permanently" and the add-by-typing
  boxes stay. Keyboard handling (`ListViewKeyDown`) keeps working on the selected row.

## Testing

- Service, `EvlWatcher.Tests.Integration` (no admin): successful-logon parser (types 7/10 kept; 2, 3, 5, anonymous,
  `-`, loopback dropped; IPv4-mapped normalised); task ignores an address with a logon in the window only when the
  setting is on, and counts it again once the logon is older than 24 hours; attempts/strikes accumulate and carry
  over on reload; `<BanDetails>` read/write round-trip, missing element, orphan entries, and missing
  `<SkipLoggedInAddresses>` defaulting by rule name.
- Console, `EvlWatcherConsole.Tests`: DTO → row mapping and "unknown" display, merge/diff of rows, `IpListSearch`
  on rows, row commands call the right client methods (permanent → whitelist calls remove then add), rule editor
  round-trips the new checkbox, `ShippedRulesTests` checks the two 131 rules have it on, `ThemeResourceTests` green.

## Release

v3.5.0: version bumps per AGENTS.md. The release notes must say (1) console and service must both be 3.5,
(2) existing installs get the 131 fix automatically, (3) check the permanent list for addresses of your own users that
the old behaviour banned.

## Left to the builder

Analyzer "Ban" actions go through `SetPermanentBans` and get temp details when present, otherwise `manual` (builder call). Normalise IPv4-mapped addresses on both the 4624 side and the rule side (builder call).

Class and file names, where the 4624 query helper lives, exact column widths, how the
`GetPermaBanVictims` details are returned, and the wording of hints and tooltips.
