# Changelog

All notable changes to Warden are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

Warden is in **alpha**: anything may still change between releases. Settings shows the full version. Finder shows the base version (for example `0.1.0`), because macOS version fields can't carry an `-alpha` suffix.

> **Renumbered on 2026-09-30:** the first two releases were originally published as 1.0.0 and 1.1.0. They are now 0.1.0-alpha.1 and 0.1.0-alpha.2 to reflect that Warden is pre-release software. One commit message in the history still says "(1.1)"; it refers to 0.1.0-alpha.2.

## [Unreleased]

## [0.3.0-alpha.1] - 2026-12-30

### Added
- Resizable menu bar dashboard with a scrolling process list and the latest alert. It remembers its size, position and sort order.
- Separate resizable Inspector for Live, Disk, Network, Alerts, Review processes, Rules and Settings.
- Expandable app groups, a session pin for one app, a pausable Live list and ten-minute CPU, memory, writes and network charts for apps and helpers.
- Searchable alerts and saved incidents with time ranges, contributors, free-space readings and folder growth when available. Open an incident from a notification or the free-space chart and inspect a current process from the saved evidence. Mute notifications by category for 15 minutes, an hour or a day.
- Folder scans now include direct files and support saving a session baseline to compare growth, shrinkage and removals. Incomplete scans report skipped items and skip comparisons.
- Searchable network activity and destination history. Disk and network totals have independent resets.
- Flag apps, files, folders, addresses and alerts to find them again in the new Flagged tab. An app and its helpers share one flag. Flagged alerts are kept when you clear the list or pass 300 alerts.
- Warden’s own flags now appear beside apps in every view. Settings has a switch for each rule and one that limits flags to Review processes and process details.
- A size setting from 100% to 300% for people who need larger text, with ⌘+, ⌘− and ⌘0 in every window. Text, controls, menus and confirmations grow together and stay sharp.
- Check for updates in Settings. Warden downloads a newer release from GitHub, verifies it, replaces itself and restarts. It contacts GitHub only when you ask.
- Rule search, an Enforce preview and pause control, startup recovery records, retryable restores and Restore all.
- Standalone fixture tests and optional offscreen light and dark UI renders. The macOS workflow runs the fixtures, type-checks Swift 6 and verifies signatures, checksums and architectures for all three archives.

### Changed
- Start at login and macOS notifications are opt-in through Settings. Warden no longer asks on first launch. Hostname lookups default to off. Notifications hide app names, paths and destinations by default.
- Alert thresholds use decimal GB. A zero threshold disables an alert. Write and upload settings share a clearly labeled interval.
- Purge is now Review processes. Selection tools replace prior choices. Only visible checked rows are reviewed. Root and other users require opt-in. Permissions do not count as attention flags unless you turn them on in Settings. Apps you flagged always count.
- Stop autostart can disable future starts without quitting. Block and Enforce request normal quits without automatic force escalation. Persistent changes use detected launch jobs with a known prior state.
- Local data controls separate alerts, logs, learned addresses and free-space history. The destination list ages out older addresses individually. The free-space graph survives restarts and shows gaps and the observed time span.

### Fixed
- Process details remain tied to a PID, start time and executable path. Exited instances become read-only. Pending signers and protected descendants are spared by automatic actions.
- Block only requests quits for processes owned by the current user. Unreadable protection rules pause automatic and bulk actions and preserve the original data.
- Unread status follows individual alerts across restarts. Searching and opening one alert no longer clears unrelated unread items.
- Failed samples no longer turn lifetime counters into sudden writes or missing capacity into a full-disk alert. A failed network read does not consume the initial learning pass.
- Sequential writers receive separate growth estimates. Shared growth is counted once per folder. Quiet now requires both disk and network readings and describes only the latest sample.
- Failed or cancelled startup restoration retains the unresolved jobs for retry. A cancelled disk scan no longer shows a previous folder’s total.
- Quit and force quit have explicit confirmation and result reporting. The default confirmation action cancels.
- Quitting an app no longer ends its helper processes while it may still be asking you to save. This matters most for browsers and Electron apps.
- Warden saves history in the background, finishes pending writes on quit and reports problems loading or saving state.

## [0.2.0-alpha.1] - 2026-10-02

### Added
- **Flags** on processes worth a second look, shown as coloured chips in Purge and explained in the process detail view:
  - suspicious: unsigned, executable deleted while running, runs from a temp/Downloads/cache/hidden folder;
  - bloat: a helper still running after its app was closed, updaters, idle for 3+ days;
  - permissions: root, listening on a network-facing port, and macOS privacy grants (Full Disk Access, Accessibility, Screen Recording, Input Monitoring, Camera, Microphone, …) read from the TCC databases.
- **Stop autostart** and **Block** (⋯ menu in Purge, right-click in Live, buttons in process details). Stop autostart switches off an app's launchd jobs and login item for good (`launchctl disable` + `bootout`) and quits it; Block also kills it whenever it reappears and disables any new launchd job found behind it. Both are listed under *Stopped & blocked* and can be undone. Whitelisted and system processes can't be blocked; launchd labels are validated before reaching a shell.
- Purge selection tools: **All**, **None**, **Flagged**, and **select by regex** against name and path.
- Purge sorting by flags, name, memory, CPU or age, and a **Flagged only** filter.
- `--dump` lists each candidate's flags.
- Tests for selection, every flag rule, listener parsing, the TCC reader, launchd parsing, the block rule and a real disable/re-enable round trip on a throwaway launchd job (62 checks in total).

### Changed
- **Nothing in Purge is ticked by default.** Previously apps and background processes started ticked.
- Standalone executables (not only app bundles) now get their signature checked, in the background and cached the same way. Like bundles, they're protected from Purge until the check finishes.

### Fixed
- **Kill confirmations didn't work.** The Purge confirmation (and the one for killing a macOS system process from Live) opened as a system dialog that never became active inside the menu bar popup: its button stayed grey and clicking it just hid the popup. Confirmations are now a card inside the popup.
- Regex `^` and `$` match per line, so a pattern can anchor to the path as well as the name.

## [0.1.0-alpha.2] - 2026-09-30

### Added
- **Network tab**: every app with open connections, with live download/upload rates or totals since the last reset. Data comes from `nettop`, which needs no root and sees every process.
- **New destinations log**: records the first time each app talks to a new remote address. On first launch Warden learns existing connections silently instead of flooding the log.
- **Host names** for remote addresses via reverse DNS, with a Settings toggle to show raw IPs only.
- **Upload alert**: when a single app uploads ≥ 1 GB within the alert window (adjustable).
- **Optional notification** when an app connects somewhere new (off by default).
- **Process detail view**: click a process in Live or Network to see the files it has open for writing (size and growth rate), the files it wrote in the last 10 minutes, and its live connections.
- **Where writes are landing** (Disk tab): the folders that grew most in the last 10 minutes and the processes writing there. Built from whole-disk file events plus open-file scans that share one size baseline, so bytes aren't counted twice.
- Big-write alerts now name the file or folder being written.
- Tests for `nettop` parsing (IPv6, commas in process names), open-file detection, write attribution, signature-cache invalidation and the "still verifying" safeguard (37 checks in total).

### Changed
- App signature checks now run in the background instead of blocking the first sample. On a busy disk the first sample used to take up to a minute; it's now immediate.
- Signature results are cached until the app's executable or `Info.plist` changes. The cache is keyed on inode, size and ctime, which a normal user can't forge. It used to re-check every 10 minutes, re-hashing multi-GB game binaries each time.
- CPU use under heavy disk load dropped from about 9% to about 2% of one core.
- Test and preview builds keep their own state and log files instead of sharing the real app's.

### Security
- A process whose signature hasn't been verified yet is treated as protected, together with everything it started. A purge right after login therefore can't kill a whitelisted app. Enforce mode verifies a newly launched app immediately, so apps can't slip past it while verification is pending.

### Privacy
- Reverse-DNS lookups are Warden's only network traffic. They go to the DNS server the Mac already uses and can be switched off in Settings.

## [0.1.0-alpha.1] - 2026-09-30

### Added
- Menu bar app with Live, Disk, Purge, Alerts and Settings tabs.
- Live process list with CPU, memory and disk-write rate; kill, whitelist and reveal actions.
- Disk tab: free space with a 24-hour graph, top writers since reset, a folder-size browser, a "Usual suspects" scan and Time Machine snapshot info.
- Purge: kills everything except Apple system binaries, system extensions, whitelisted apps and their children. Root processes are opt-in and ask for the admin password.
- Whitelist that matches apps by bundle ID plus Apple-verified signing team, with exact-path, folder-prefix and loose `*substring` rules.
- Alerts for big writes by one process, fast free-space drops and a nearly full disk, sent as notifications and written to a rotating log.
- Enforce mode, which quits non-whitelisted apps as soon as they launch.
- Start at login (asked on first run), single-instance guard, hardened runtime.
- Universal (Apple Silicon + Intel) builds and a test suite.

[Unreleased]: https://github.com/hcohm/Warden/compare/v0.3.0-alpha.1...HEAD
[0.3.0-alpha.1]: https://github.com/hcohm/Warden/compare/v0.2.0-alpha.1...v0.3.0-alpha.1
[0.2.0-alpha.1]: https://github.com/hcohm/Warden/compare/v0.1.0-alpha.2...v0.2.0-alpha.1
[0.1.0-alpha.2]: https://github.com/hcohm/Warden/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/hcohm/Warden/tree/v0.1.0-alpha.1
