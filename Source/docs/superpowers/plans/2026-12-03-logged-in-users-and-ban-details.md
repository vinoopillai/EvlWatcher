# Logged-in users are not banned, ban details, row actions — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop connection-counting rules from banning users who logged in over RDP in the last 24 h, show ban date / until / strikes / attempts / rule for every banned IP, and put action buttons on each list row.

**Architecture:** The service reads RDP successful logons (4624, types 7/10) once per scan and hands the map to rules that opt in (`SkipLoggedInAddresses`). Rules track attempts next to strikes and report `BanInfo` records; the service merges them for temporary bans and stores permanent-ban details in a new `<BanDetails>` section. The two ban-list WCF calls return `BannedAddressDTO[]`; the console shows them as `GridView` rows with per-row buttons in a stacked layout.

**Tech Stack:** C# 7.x, .NET Framework 4.7.2, WCF named pipes, WPF (MVVM), MSTest.

**Spec:** `Source/docs/superpowers/specs/2026-12-03-logged-in-users-and-ban-details-design.md` (read it; this plan argues from it).

## Global Constraints

- Work on a new branch `v3.5` from `master`; one commit per task. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Service projects are legacy csproj: **every new `.cs` file must be added to its `.csproj` `<Compile Include=...>`** (service, WCF, integration tests if not globbed — check).
- C# 7.x style: `#region`s, `_camelCase` fields, block-scoped namespaces, `lock (_syncObject)` for shared state, log via `ILogger.Dump(msg, SeverityLevel)`.
- WCF contract: primitives, strings, arrays, `[DataContract]` DTOs only; DTOs in `EvlWatcher.WCF/DTOs`. Console compiles the contract from source (check `EvlWatcherConsole.csproj` links the new DTO file).
- config.xml writes only through `ConfigFile.Save`. `<Banlist>` stays the source of truth; `<BanDetails>` is extra info.
- Successful logon = Security 4624, `LogonType` 10 or 7 only; not `ANONYMOUS LOGON`, not SID `S-1-5-7`/`S-1-0-0`, IP not loopback/unspecified/own address (private LAN kept); IPv4-mapped → IPv4. Lookback **24 hours**.
- `SkipLoggedInAddresses` missing in XML → `true` for `BlockRDPBrutersByRdpCore131` and `BlockRDPBrutersByRdpCore131_IPV6`, else `false`. DTO `bool?`, null = keep.
- UI: light theme only, `DynamicResource` brushes, icon buttons need `ToolTip` + `AutomationProperties.Name` (include the address), `ThemeResourceTests` green. Dates local `yyyy-MM-dd HH:mm`; "until" as `HH:mm` when today. Missing values: "unknown" (permanent list), "–" (temporary list).
- Builds/tests (from `Source\`, VS Developer PowerShell, elevated not required except firewall tests):
  - Service: `msbuild EvlWatcher\EvlWatcher.sln -t:EvlWatcher -p:Configuration=Release "-p:Platform=Mixed Platforms"` then `dotnet build EvlWatcher\EvlWatcher.Tests.Integration -c Release -p:BuildProjectReferences=false` then `dotnet test EvlWatcher\EvlWatcher.Tests.Integration -c Release --no-build --filter "FullyQualifiedName!~FirewallApiTests&FullyQualifiedName!~RealRegistryDataTests"`
  - Console: `dotnet test EvlWatcherConsole\EvlWatcherConsole.Tests -c Release`

## Review Focus

1. **Own user banned before any 4624 exists** (first connect burst on a fresh day): expected to still be banned — acceptable; but a user with a type-7/10 logon at 23 h 59 m must be skipped and at 24 h 01 m counted. Test in Task 3 (`SkipsOnlyWithinLookback`).
2. **Security log unreadable / missing** (non-English or locked-down server): scan must continue with an empty map and one Warning, not disable rules. Test in Task 2 (`ReaderReturnsEmptyOnMissingLog` via an injectable reader func).
3. **config.xml with `<Banlist>` entries but no `<BanDetails>`, or a `<Ban>` with malformed `Since`/`Strikes`**: list still loads; bad attributes become null. Test in Task 5 (`MalformedBanDetailIsIgnoredNotFatal`).
4. **Same IP banned by two rules**, and an IP whose temp ban expires between refreshes: one row, merged; row disappears without throwing. Tests in Task 6 (`MergeCombinesRules`) and Task 7 (`SyncRemovesAndUpdatesInPlace`).
5. **Whitelisting from the permanent list** must remove the ban *before* adding the whitelist entry, and Ctrl+C on a row copies the bare IP. Tests in Task 7 (`WhitelistPermanentRemovesThenAdds`, `RowToStringIsAddress`).

---

### Task 1: Successful-logon parsing

**Files:**
- Create: `EvlWatcher/EvlWatcher/tasks/SuccessfulLogonParser.cs` (namespace `EvlWatcher.Tasks`)
- Modify: `EvlWatcher/EvlWatcher/tasks/GenericIPBlockingTask.cs` (expose own-address check), `EvlWatcher/EvlWatcher/EvlWatcher.csproj`
- Test: `EvlWatcher/EvlWatcher.Tests.Integration/SuccessfulLogonTests.cs`

**Interfaces:**
- Produces:
  - `internal static class SuccessfulLogonParser`
    - `static bool TryGetAddress(string eventXml, out IPAddress address)` — true only for a 4624 matching the Global Constraints filter.
    - `static Dictionary<IPAddress, DateTime> Collect(IEnumerable<ExtractedEventRecord> events)` — latest `TimeCreated` per address.
  - `GenericIPBlockingTask.IsOwnAddress(IPAddress ip)` — `internal static bool`, loopback / unspecified / `OwnAddresses`.
  - Test helper `LogonSamples.Logon4624(string ip, int logonType, string user = "alice", string sid = "S-1-5-21-1-2-3-1001")` returning event XML in the real format (copy element layout from the spec's sample log).

- [ ] **Step 1: Create branch** `git checkout -b v3.5`
- [ ] **Step 2: Write failing tests** in `SuccessfulLogonTests`:
  - `KeepsRdpLogonTypes`: types `10` and `7` from `117.217.59.240` → true, address equals that IP.
  - `DropsOtherLogonTypes`: types `2`, `3`, `5` → false.
  - `DropsAnonymousAndNullSid`: user `ANONYMOUS LOGON` → false; sid `S-1-5-7` → false; sid `S-1-0-0` → false.
  - `DropsMissingOrLocalAddress`: IpAddress `-`, `127.0.0.1`, `::1` → false; `192.168.1.20` → true.
  - `NormalisesMappedIPv6`: `::ffff:117.217.59.240` → address `117.217.59.240`.
  - `DropsOtherEventIds`: same XML with EventID 4625 → false.
  - `CollectKeepsLatestPerAddress`: two events for one IP at t and t+5 min, one for another IP → 2 entries, first = t+5 min.
- [ ] **Step 3: Run** service test command. Expected: compile FAIL (`SuccessfulLogonParser` missing).
- [ ] **Step 4: Implement** `SuccessfulLogonParser` (parse with `XDocument`, namespace-agnostic `Data[@Name]` lookup; catch `XmlException` → false) and `IsOwnAddress`; add to csproj.
- [ ] **Step 5: Run** tests. Expected: PASS.
- [ ] **Step 6: Commit** `Service: parse successful RDP logons (4624 types 7/10)` — include the spec and this plan (`Source/docs/superpowers/...`) in this first commit.

### Task 2: Reading successful logons each scan

**Files:**
- Create: `EvlWatcher/EvlWatcher/tasks/SuccessfulLogonReader.cs`
- Modify: csproj
- Test: `EvlWatcher/EvlWatcher.Tests.Integration/SuccessfulLogonTests.cs`

**Interfaces:**
- Consumes: Task 1 `SuccessfulLogonParser.Collect`. (Wiring into `EvlWatcher.Run` happens in Task 3, once the task properties exist.)
- Produces:
  - `internal sealed class SuccessfulLogonReader`
    - `static readonly TimeSpan Lookback = TimeSpan.FromHours(24)`
    - `static string BuildQuery(TimeSpan lookback)` → exactly
      `*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= 86400000]] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7']]` for 24 h.
    - `.ctor(ILogger logger, Func<string, IEnumerable<ExtractedEventRecord>> readSecurityLog = null)` — default reads `Security` with `EventLogQuery(..., PathType.LogName, query) { ReverseDirection = true }`.
    - `Dictionary<IPAddress, DateTime> Read()` — on `EventLogNotFoundException` / `UnauthorizedAccessException` / `EventLogException`: Warning logged **once per reader instance**, returns empty.

- [ ] **Step 1: Failing tests:** `BuildQueryFor24Hours` (string above); `ReaderReturnsEmptyOnMissingLog` (func throws `EventLogNotFoundException` twice → both reads empty, `TestLogger` has exactly one Warning); `ReaderCollectsFromFunc` (func yields two logon XMLs → map of 2).
- [ ] **Step 2: Run.** Expected: compile FAIL.
- [ ] **Step 3: Implement** the reader.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Service: reader for RDP logons (24 h, filtered XPath)`.

### Task 3: Rule skips logged-in addresses; attempts and ban details

**Files:**
- Create: `EvlWatcher/EvlWatcher/DTOs/BanInfo.cs` (namespace `EvlWatcher.DTOs`)
- Modify: `EvlWatcher/EvlWatcher/tasks/GenericIPBlockingTask.cs`, `EvlWatcher/EvlWatcher/tasks/IPBlockingLogTask.cs`, `EvlWatcher/EvlWatcher/EvlWatcher.cs` (`Run`, before the event loop ~line 722), csproj
- Test: `EvlWatcher/EvlWatcher.Tests.Integration/BanDetailsTaskTests.cs`

**Interfaces:**
- Produces:
  - `internal sealed class BanInfo { IPAddress Address; DateTime? BannedAt /*local*/; DateTime? Until /*local*/; int? Strikes; int? Attempts; string Rules; }` (public get/set properties).
  - `GenericIPBlockingTask`: `public bool SkipLoggedInAddresses { get; set; }` (from config in `FromConfiguration`, Task 4), `public IDictionary<IPAddress, DateTime> SuccessfulLogons { get; set; }` (may be null = none).
  - `IPBlockingLogTask`: `public abstract List<BanInfo> GetBanDetails();` `public abstract List<BanInfo> GetPermaBanVictimsWithDetails();` and `GetPermaBanVictims()` becomes non-abstract `=> GetPermaBanVictimsWithDetails().Select(b => b.Address).ToList()`.
- Behaviour: new `_attemptCount` dictionary; on every ban (normal or country) `+= sourceToCount[ip]`; removed together with `_bannedCount` (`Forget`, going permanent); copied in `CarryOverStateFrom`. Skip rule: when `SkipLoggedInAddresses` and `SuccessfulLogons` has the address (IPv4-mapped normalised) with time `>= DateTime.Now - SuccessfulLogonReader.Lookback` → don't count, Verbose log `"{Name}: ignored {ip}, it logged in successfully at {time}"`. Perma details: `BannedAt = DateTime.Now`, `Until = null`, strikes, attempts, `Rules = Name`.

- [ ] **Step 1: Failing tests** (use `TestTaskConfig` + `Failures(...)` pattern from `CountryRuleTests`; extend `TestTaskConfig` with `SkipLoggedInAddresses` in Task 4 — here set the task property directly):
  - `SkipsOnlyWithinLookback`: skip on, 5 failures from X, logon at now−23h59m → no ban; logon at now−24h01m → banned.
  - `SkipOffStillCounts`: skip off, logon now → banned.
  - `AttemptsAccumulateAcrossStrikes`: `LockTime = 0`, three rounds of 5 failures → `GetBanDetails()` / after third: `GetPermaBanVictimsWithDetails()` single entry, `Strikes == 3`, `Attempts == 15`, `Rules == "BlockRDPBrutersBySecurity4625"`.
  - `BanDetailsReportUntil`: one ban → `Until == BannedAt + LockTime s`, `Strikes == 1`, `Attempts == 5`.
  - `CarryOverKeepsAttempts`: ban, new task `CarryOverStateFrom(old)` → same attempts.
  - `ForgetClearsAttempts`.
- [ ] **Step 2: Run.** Expected: compile FAIL.
- [ ] **Step 3: Implement** as described; add `BanInfo.cs` to csproj. Wire Task 2 into `Run`: one `SuccessfulLogonReader` per outer loop; at the start of each scan, if any task in `SnapshotLogTasks()` is a `GenericIPBlockingTask` with `Active && SkipLoggedInAddresses`, call `Read()` and assign the map to every such task's `SuccessfulLogons` **before** any `ProvideEvents`; otherwise skip the query.
- [ ] **Step 4: Run** all service tests (existing `CountryRuleTests` must still pass). Expected: PASS.
- [ ] **Step 5: Commit** `Service: rules skip logged-in addresses, track attempts and report ban details`.

### Task 4: `SkipLoggedInAddresses` rule setting end to end (service side)

**Files:**
- Modify: `EvlWatcher/EvlWatcher/Config/IPersistentTaskConfiguration.cs`, `XmlTaskConfig.cs`, `RuleMapper.cs`, `EvlWatcher.WCF/DTOs/GenericIPBlockingTaskDTO.cs`, `EvlWatcher/EvlWatcher/config.xml`, `GenericIPBlockingTask.FromConfiguration`, `EvlWatcher/EvlWatcher.Tests.Integration/CountryRuleTests.cs` (`TestTaskConfig`)
- Test: `EvlWatcher/EvlWatcher.Tests.Integration/SkipLoggedInSettingTests.cs`

**Interfaces:**
- Produces: `IPersistentTaskConfiguration.SkipLoggedInAddresses { get; set; }` (setter writes `<SkipLoggedInAddresses>` via `WriteTaskConfig` unless loading, creating the element if missing); `XmlTaskConfig.DefaultSkipLoggedIn(string taskName)` `internal static bool`; `GenericIPBlockingTaskDTO.SkipLoggedInAddresses` `[DataMember] bool?`; `RuleMapper` maps both ways, null = keep.

- [ ] **Step 1: Failing tests:** `MissingElementDefaultsByRuleName` (both 131 names → true, `BlockRDPBrutersBySecurity4625` → false); `ElementOverridesDefault` (`false` on a 131 rule → false); `SetterWritesElement` (temp `ConfigFile.Path` pattern from `CountryContractTests.ServiceConfigDefaultsAutoUpdateToTrue`, set true on 4625 rule, reload → true and element present); `MapperNullKeepsValue`; `ShippedConfigHasSettingOnRdp131Only` (load `EvlWatcher/config.xml`: true on both 131 rules, false on all others, element present on every task).
- [ ] **Step 2: Run.** Expected: compile FAIL.
- [ ] **Step 3: Implement**; add `<SkipLoggedInAddresses>` with a short comment to every `<Task>` in shipped `config.xml` (true only on the two 131 rules); update the 131 rule descriptions to say logged-in RDP users are no longer counted.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Service: SkipLoggedInAddresses rule setting (on by default for the RdpCore131 rules)`.

### Task 5: Permanent-ban details in config.xml

**Files:**
- Modify: `EvlWatcher/EvlWatcher/Config/IPersistentServiceConfiguration.cs`, `XmlServiceConfig.cs`
- Test: `EvlWatcher/EvlWatcher.Tests.Integration/BanDetailsConfigTests.cs`

**Interfaces:**
- Consumes: Task 3 `BanInfo`.
- Produces: `IList<BanInfo> PermanentBanDetails { get; }` (only for addresses in the blacklist; missing ones not listed); `bool AddBlackListAddress(IPAddress address, BanInfo details)` (details may be null; writes `<Banlist>` and `<BanDetails>` in one `ConfigFile.Save`); existing `AddBlackListAddress(IPAddress)` → calls it with null; `RemoveBlackListAddress` also drops the `<Ban>`. XML: `<BanDetails><Ban Address Since(UTC "o") Strikes Attempts Rule/></BanDetails>` in `<Global>`; omit attributes that are null.

- [ ] **Step 1: Failing tests:** `RoundTripsDetails` (add with details, reload → equal; `Since` stored with `Z`); `BanlistWithoutDetailsLoads` (existing Banlist only → `PermanentBanDetails` empty, blacklist intact); `RemoveDropsDetail`; `OrphanDetailDroppedOnNextWrite` (a `<Ban>` for an IP not in Banlist, then add another IP → orphan gone); `MalformedBanDetailIsIgnoredNotFatal` (`Since="x"`, `Strikes="y"` → loads, those fields null); `OlderLayoutUntouched` (`<WhiteList>`, `<Banlist>` text unchanged in format `ip;ip;`).
- [ ] **Step 2: Run.** Expected: compile FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Service: store permanent-ban details in <BanDetails>`.

### Task 6: Ban lists over WCF return details

**Files:**
- Create: `EvlWatcher.WCF/DTOs/BannedAddressDTO.cs`, `EvlWatcher/EvlWatcher/Config/BanMapper.cs`
- Modify: `EvlWatcher.WCF/IEvlWatcherService.cs`, `EvlWatcher.WCF/EvlWatcher.WCF.csproj`, `EvlWatcher/EvlWatcher/EvlWatcher.cs` (`GetTemporarilyBannedIPs`, `GetPermanentlyBannedIPs`, `SetPermanentBan(s)`, `SetPermanentBanInternal`, the `Run` perma-ban poll), service csproj
- Test: `EvlWatcher/EvlWatcher.Tests.Integration/BanMapperTests.cs`

**Interfaces:**
- Consumes: Tasks 3 and 5.
- Produces:
  - `[DataContract] BannedAddressDTO { string Address; DateTime? BannedSince; DateTime? BannedUntil; int? Strikes; int? Attempts; string Rules; }` — all `[DataMember]`, times UTC.
  - Contract: `BannedAddressDTO[] GetTemporarilyBannedIPs();` `BannedAddressDTO[] GetPermanentlyBannedIPs();` (other operations unchanged).
  - `internal static class BanMapper`: `List<BanInfo> Merge(IEnumerable<BanInfo> perRule)` (group by address: earliest BannedAt, latest Until, max Strikes, sum Attempts (null if all null), Rules distinct joined `", "` in first-seen order); `BannedAddressDTO ToDto(BanInfo b)` (local → UTC); `BanInfo ManualBan(IPAddress a, DateTime now)` (`Rules = "manual"`, counts null).
- Service behaviour: temp list = `Merge` of all tasks' `GetBanDetails()` restricted to `_lastPolledTempBans`, minus whitelisted and permanent (as today). Perma list = blacklist, each with its `PermanentBanDetails` entry or address-only DTO. `Run` uses `GetPermaBanVictimsWithDetails()` and passes details to `AddBlackListAddress`. WCF `SetPermanentBan(s)`: details = merged temp details for the address with `BannedAt = now`, `Until = null`; else `ManualBan` (this covers Analyzer bans).

- [ ] **Step 1: Failing tests:** `MergeCombinesRules` (two BanInfos for one IP from rules A and B → one entry, values per rules above, `Rules == "A, B"`); `MergeKeepsSeparateAddresses`; `ToDtoConvertsToUtc`; `ManualBanHasNoCounts`.
- [ ] **Step 2: Run.** Expected: compile FAIL.
- [ ] **Step 3: Implement**; add new files to both csproj files. Make sure the console project still compiles the contract (it will fail until Task 7 — **do Task 7 before running console tests**).
- [ ] **Step 4: Run** service build + tests. Expected: PASS.
- [ ] **Step 5: Commit** `Service + contract: ban lists return BannedAddressDTO with date, strikes, attempts, rules`.

### Task 7: Console rows, sync and row actions (no XAML yet)

**Files:**
- Create: `EvlWatcherConsole/EvlWatcherConsole/ViewModel/BannedAddressRow.cs`, `EvlWatcherConsole/EvlWatcherConsole/ViewModel/BanListActions.cs`, `EvlWatcherConsole/EvlWatcherConsole/Model/IBanListClient.cs`
- Modify: `Model/EvlWatcherModel.cs`, `ViewModel/MainWindowViewModel.cs`, `ViewModel/IpListSearch.cs` (only if matching uses `ToString()` it already works — verify), `EvlWatcherConsole.csproj` (link `BannedAddressDTO.cs` if DTOs are linked file by file)
- Test: `EvlWatcherConsole.Tests/BannedAddressRowTests.cs`, `EvlWatcherConsole.Tests/BanListActionsTests.cs`, update `IpListSearchTests.cs`

**Interfaces:**
- Consumes: Task 6 DTO and contract.
- Produces:
  - `IBanListClient { void RemoveTemporaryBan(IPAddress a); void AddPermanentIPBan(IPAddress a); void AddPermanentIPBans(IPAddress[] a); void RemovePermanentIPBan(IPAddress a); void AddWhiteListEntry(string s); void RemoveWhiteListEntry(string s); }` implemented by `EvlWatcherModel` (make the two `internal` methods public).
  - `EvlWatcherModel.GetTemporaryBans()` / `GetPermanentBans()` → `IList<BannedAddressDTO>`; `IAnalyzerClient` string methods map `.Address`.
  - `BannedAddressRow : GuiObject` — `IPAddress Address`, `DateTime? BannedSince`, `DateTime? BannedUntil` (local), `int? Strikes`, `int? Attempts`, `string Rules`, `bool IsPermanent`; text props `BannedSinceText`, `BannedUntilText`, `StrikesText`, `AttemptsText`, `RulesText`; `static BannedAddressRow FromDto(BannedAddressDTO dto, bool isPermanent)`; `static string FormatUntil(DateTime? until, DateTime now)`; `static void Sync(ObservableCollection<BannedAddressRow> target, IList<BannedAddressRow> fresh)` (match by address: remove missing, update existing in place with change notifications, append new); `override string ToString() => Address.ToString()`.
  - `BanListActions(IBanListClient client)` with `ICommand`s taking the row/pattern as parameter: `LiftTemporaryBan`, `BanPermanently`, `WhitelistTemporary`, `WhitelistPermanent` (remove perma, then add whitelist), `RemovePermanentBan`, `RemoveWhiteListEntry`. `MainWindowViewModel.Actions` exposes it; its `CanExecute` is false when `!IsServiceResponding` (pass a `Func<bool>`).
  - `MainWindowViewModel.TemporarilyBannedIPs` / `PermanentlyBannedIPs` become `ObservableCollection<BannedAddressRow>`; refresh uses `Sync` on the dispatcher; `MoveAllTemporaryToPermaCommand` uses `Address`. Remove `SelectedTemporaryIP`/`SelectedPermanentIP`-based commands `MoveTemporaryToPermaCommand`, `MoveTemporaryToWhiteListCommand`, `RemoveTemporaryBanCommand`, `RemovePermaBanCommand`, `RemoveWhiteListFilterCommand` (XAML updated in Task 8).

- [ ] **Step 1: Failing tests:**
  - `FromDtoConvertsToLocalAndFormats`: DTO since `2026-12-03T09:40:00Z` → `BannedSinceText == <that instant local>.ToString("yyyy-MM-dd HH:mm")`.
  - `MissingValuesShowUnknownOrDash`: permanent row with nulls → "unknown" for since/strikes/attempts/rules; temporary → "–".
  - `FormatUntilTimeOnlyWhenToday`: now 2026-12-03 15:00, until 16:11 same day → `"16:11"`; until next day 01:00 → `"2026-12-04 01:00"`.
  - `SyncRemovesAndUpdatesInPlace`: target [A(strikes 1), B]; fresh [A(strikes 2), C] → [A, C], A is the same instance with `Strikes == 2`.
  - `RowToStringIsAddress`.
  - `WhitelistPermanentRemovesThenAdds`: fake client records calls → `["RemovePermanentIPBan 203.0.113.7", "AddWhiteListEntry 203.0.113.7"]`.
  - `EachRowCommandCallsItsClientMethod` (lift, ban permanently, whitelist temporary, remove permanent, remove whitelist entry).
  - `CommandsDisabledWhenServiceNotResponding`.
  - `IpListSearchTests`: add a case filtering `BannedAddressRow` items by partial IP and by rule name.
- [ ] **Step 2: Run** console tests. Expected: compile FAIL.
- [ ] **Step 3: Implement.** Make `IpListSearch.Matches` also check `BannedAddressRow.Rules` (case-insensitive).
- [ ] **Step 4: Run** `dotnet build EvlWatcherConsole\EvlWatcherConsole.sln -c Release` (XAML still references removed commands → fix bindings minimally or do Task 8 in the same session before building the app) and console tests. Expected: tests PASS.
- [ ] **Step 5: Commit** `Console: ban rows with details, row actions, IBanListClient`.

### Task 8: Stacked layout with columns and row buttons

**Files:**
- Modify: `EvlWatcherConsole/EvlWatcherConsole/View/MainWindow.xaml` (Bans & Whitelist tab, ~lines 100–235), `Themes/Light.xaml` (implicit styles for `GridViewColumnHeader` and a `ListView` with `GridView` if not themed)
- Test: `EvlWatcherConsole.Tests/ThemeResourceTests.cs` (existing, must stay green); add `BanListLayoutTests` only if `ThemeResourceTests` has a pattern for checking XAML text.

**Interfaces:**
- Consumes: Task 7 `Actions`, row text properties, collections.

- [ ] **Step 1:** Replace the three-column grid with: row 0 = Temporary card (full width), row 1 = grid with Permanent card (`*` ≈ 3) and Whitelist card (`*` ≈ 2). Temporary columns: Address, Banned at, Until, Strikes, Attempts, Rule, actions (Lift `CancelIcon`, Ban permanently `LockIcon`, Whitelist `UnlockIcon`). Permanent: Address, Banned at, Strikes, Attempts, Rule, actions (Whitelist `UnlockIcon`, Remove `CancelIcon`). Whitelist: Pattern, actions (Remove `CancelIcon`). Buttons: `Style="{StaticResource IconButtonStyle}"`, `Command="{Binding DataContext.Actions.X, RelativeSource={RelativeSource AncestorType=ListView}}"`, `CommandParameter="{Binding}"`, ToolTip + `AutomationProperties.Name` such as "Lift the temporary ban for {address}" (use `MultiBinding`/`StringFormat`). Keep "Ban all permanently", the add-by-typing boxes with their add buttons, empty-list hints, count badges, `KeyDown="ListViewKeyDown"`. Remove the old select-then-click icon buttons.
- [ ] **Step 2:** Add theme styles for any newly used control type to `Light.xaml` (header background/foreground/padding from existing brushes).
- [ ] **Step 3: Run** console build + tests. Expected: PASS (incl. `ThemeResourceTests`).
- [ ] **Step 4: Manual check:** run `EvlWatcherConsole.exe` against a running 3.5 service (dev VM): lists render, row buttons work, Ctrl+C copies the IP, search filters all three lists, window at 1280×720 shows all columns without horizontal scroll in the temporary list.
- [ ] **Step 5: Commit** `Console: stacked Bans & Whitelist layout with detail columns and row buttons`.

### Task 9: Rule editor checkbox

**Files:**
- Modify: `EvlWatcherConsole/EvlWatcherConsole/ViewModel/RuleEditorViewModel.cs`, `View/RulesView.xaml`
- Test: `EvlWatcherConsole.Tests/RulesViewModelTests.cs` (or a new `SkipLoggedInOptionTests.cs` beside `CountryOptionTests.cs`), `ShippedRulesTests.cs`

**Interfaces:**
- Consumes: Task 4 `GenericIPBlockingTaskDTO.SkipLoggedInAddresses`.
- Produces: `RuleEditorViewModel.SkipLoggedInAddresses` (bool; loads `dto.SkipLoggedInAddresses ?? false`, participates in dirty tracking and `ToDto`, always sends a non-null value).

- [ ] **Step 1: Failing tests:** `LoadsAndSavesSkipLoggedIn` (dto true → property true → `ToDto` true); `ChangingSkipMarksDirty`; `WizardLeavesSkipOff` (new rule → false); `ShippedRdp131RulesSkipLoggedIn` in `ShippedRulesTests` (read `<SkipLoggedInAddresses>` from ShippedConfig for both 131 rules → `true`).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement**; checkbox text "Don't count addresses that logged in successfully in the last 24 hours (Remote Desktop logins only)" with hint "Meant for rules that count connections, not failed logins." Hidden in the wizard (same mechanism as the country option).
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `Console: rule option to skip logged-in addresses`.

### Task 10: Version 3.5.0 and release notes

**Files:**
- Modify: `Properties/AssemblyInfo.cs` (service, WCF, console), `View/MainWindow.xaml` title, `EvlWatcher/EvlWatcher/NSIS/make.nsi` `OutFile`, `../README.md` download link, `AGENTS.md` (document `SkipLoggedInAddresses`, `<BanDetails>`, the changed list calls, row actions)
- Create: `../Versions/v3/` release notes for v3.5.0 (follow the existing notes' format)

- [ ] **Step 1:** Bump all versions to 3.5.0.
- [ ] **Step 2:** Release notes must state: console and service must both be 3.5 (older console can't read the new lists); existing installs get the RdpCore131 fix automatically; check the permanent list for your own users' addresses banned by the old behaviour; permanent bans from before 3.5 show "unknown" details.
- [ ] **Step 3: Run** both full test suites. Expected: PASS.
- [ ] **Step 4: Commit** `Release v3.5.0: logged-in RDP users are no longer banned; ban details and row actions`. Building/signing the installer is left to the user.
