# Warden 👁

**See what’s using your Mac, where disk space went, and which apps are talking to the network.** Warden is a native macOS menu bar monitor with a resizable Inspector for investigating alerts and managing processes.

> **Alpha software.** This guide describes the unreleased source. Earlier [releases](https://github.com/hcohm/Warden/releases) have different controls and defaults. In particular, older versions can force-quit apps automatically. See the [changelog](CHANGELOG.md).

Warden runs on Apple Silicon and Intel Macs with macOS 14 Sonoma or later. It has no third-party dependencies, accounts or telemetry. History stays on your Mac. Warden contacts GitHub only when you check for updates. Optional reverse DNS sends address lookups to your system resolver and is off by default.

## Start here

Click the eye in the menu bar to open the dashboard. **Drag any edge or corner to resize it.** Warden remembers the window size and position. Scroll the process list to see more entries while the overview and controls stay in view. Switch between **CPU**, **Memory** and **Writes** to sort the list. Writes includes only processes with readable counters.

Choose a process to inspect it, open the latest alert, or click **Open Inspector**. Closing either window keeps monitoring active. Use **Quit Warden** on the dashboard to exit. In the menu bar, a warning badge indicates unread alerts or an unreadable protection list. A filled eye means Enforce is active. A drive icon signals writes over 100 MB/s.

**For larger text**, press **⌘+** or **⌘−** in any Warden window, or choose a size up to 300% in **Settings → Size**. **⌘0** returns to normal. Text, controls, menus and confirmations grow together and stay sharp. The largest sizes depend on your screen. Tooltips change the next time you open Warden. Title bars, notifications and macOS’s own dialogs keep their size.

**To investigate a sudden drop in free space**, open **Disk** and follow the incident link under the free-space graph. Orange dashed lines mark disk alerts. When there are several, use the menu beside the link to choose one. You can also find the incident in **Alerts**. Compare the free-space graph with writes by executable and the folders that grew. Use the magnifying glass to reveal a location in Finder. The snapshot remains available after the writer exits. Choose **Inspect live process** next to a contributor to see what’s running at that path now. If several processes match, choose by PID and owner. A current process may have started after the event. **Back** returns to the saved incident.

Three numbers can tell different stories. An app might write 8 GB of temporary data, keep a 2 GB export and delete everything else. **Disk writes** counts the traffic. **Growing folders** estimates changes in file size over ten minutes. **Free space** tracks the whole volume, including activity Warden couldn’t attribute.

### Explore the Inspector

- **Live** groups helpers under each app by default. Expand a group or turn off **Group apps** to inspect individual processes. Filter by name, path or PID, choose **Mine** for your processes, or **Pause** the list while monitoring continues. Click a group’s pin or choose **⋯ → Pin to top of Live** to keep one app and its helpers at the top for this session. Filters still apply. The overview averages CPU across cores. In a row, 100% means one core.
- **Process details** shows the owner, PID, start time, executable, protection status and flags. The app and its helpers share ten-minute trends for CPU, memory, writes, downloads and uploads. The selected process has its own writable files, attributed growth and connections. If it exits, the view becomes read-only even if another process gets its PID.
- **Disk** shows free space and an estimate of purgeable storage. Choose the past hour or day on the free-space graph. The change label uses the actual time observed and the chart breaks at gaps. Select a growing folder to scan it. **Disk writes** ranks executable paths since the last disk reset.
- **Network** groups active connections by app. Search by app, address, port or resolved hostname. **Since reset** shows totals by executable. **Destinations** records newly observed external IP addresses for each executable, including the port and protocol seen. The first successful sample after installation or forgetting destinations establishes a baseline. An address can appear again if Warden has aged it out of the history. Warden monitors connections and cannot block network traffic.
- **Flagged** lists what you marked to find again. Click the flag beside an app, file, folder, address or alert, and click it again to remove it. An app and its helpers share one flag. **Network** marks apps connected to an address you flagged. Flags follow a path, so flag an app again if it moves.

### Compare folder sizes

1. In **Disk**, choose **Scan location** or **Usual suspects**. The latter checks common caches, developer tools, simulators, containers, backups, Downloads and Trash.
2. Select a directory to drill down or a file to reveal it in Finder. The scan includes files directly inside the folder. **Show more** expands long lists.
3. After a complete scan, choose **Save baseline**. Run the build, export or other task you want to measure.
4. Choose **Rescan and compare**. Warden sorts by the largest changes and marks removed items. **Clear baseline** returns to the size ranking.

One baseline stays in memory for the session. Use **Stop** to cancel a scan. Partial results show how many items Warden couldn’t read and skip comparisons. Sizes estimate allocated storage on the selected volume. Shared data and filesystem metadata can affect totals. Warden does not remove files or Time Machine snapshots.

## Alerts and privacy

Both macOS notifications and starting at login are opt-in. Choose **Settings → Enable notifications** to request permission. If macOS needs approval for **Start at login**, choose **Approve in Login Items**. Notifications hide app names, paths and destinations by default. Clicking a notification opens the saved alert when available. Search **Alerts** by event, executable or folder, including paths in the saved evidence. Opening one incident marks it read. A filtered list leaves alerts outside the search results unread.

| Alert | Default threshold |
|---|---|
| Writes by executable | At least 3 GB within 10 minutes |
| Uploads by executable | At least 1 GB within 10 minutes |
| Free space drops | At least 5 GB within 10 minutes |
| Low free space | Below 15 GB |
| New external destination | Off |

The thresholds use decimal GB. Alerts appear in Warden even when macOS notifications are off. Writes and uploads share a configurable 1–120 minute interval and combine processes using the same executable path. The free-space drop interval stays at ten minutes. Set a threshold to zero to disable that alert. In an incident, mute notifications for that category across all apps for 15 minutes, an hour or a day. Events still appear in **Alerts**. Resume early there or in **Settings**.

**Full Disk Access** is optional. It can improve coverage of protected folders and let Warden show macOS privacy grants. **Settings → Privacy and permissions** links to the system control and has the switch for hostname lookups. Existing preferences can carry over after an upgrade.

### Local data

Warden keeps your flags, up to 300 alerts plus any you flagged, 500 destination events, 20,000 learned addresses (up to 2,000 per executable), 500 executable paths per totals list and 24 hours of free-space history. App trends stay in memory for up to ten minutes. Alerts, paths and addresses can contain private information even when notification previews are hidden.

- **Disk → Reset disk totals** and **Network → Since reset → Reset traffic** act independently. Neither resets rolling alert windows. A reading that spans a reset is excluded from the new total because Warden cannot split that interval exactly.
- **Alerts → Clear list** removes the timeline and saved incidents except alerts you flagged. **Settings → Local data** has separate controls for forgetting destinations, clearing free-space readings and deleting the two rotating log files. Forgetting destinations starts a new learning pass.
- Warden stores history and flags in `state.json` and startup recovery records in `rules.json`, both in `~/Library/Application Support/Warden/`. Logs use `~/Library/Logs/Warden.log` and `Warden.log.1`.

## Process controls

### Review before quitting

Open **Review processes** to select multiple processes. Nothing is selected initially. **Select visible**, **Select flagged** and **Select matches** replace the selection. Regular expressions match names and paths case-insensitively, with anchors such as `^/Applications/` applying to the path. Only checked, visible rows enter the review. Hidden and exited selections can be cleared separately. Root and other users’ processes require an explicit opt-in.

**Review quit** shows the names, PIDs, owners and paths. Warden rechecks selected instances before sending requests. Normal quits give apps a chance to prompt for unsaved work. Other processes receive a termination request. Check **Alerts** for skipped, refused or still-running processes. **More → Review force quit** is a separate choice that can discard unsaved changes.

For one process, open the **⋯** menu in Live or **More** in its details. You can also copy the path, reveal it in Finder, protect the app, or review startup actions. Protection applies to bulk selection and automatic actions. An explicit individual quit can still affect a protected or system process. Stopping a system process can end your login session.

**Warden’s flags are clues.** Unverified signatures, missing executables, unusual or hidden locations, leftover helpers and updaters can merit a closer look. **Quiet now** describes the latest reading of a process that started over three days ago. Flags appear beside apps in every view. Open the process for explanations.

Choose what Warden flags in **Settings → Flags**. Root ownership, listening ports and privacy grants are off by default and still appear in process details. Turn off **Show Warden’s flags in all views** to keep its flags to Review processes and process details. Warden flags macOS’s own processes only in their details. **Select flagged** picks what Warden flags and apps you flagged yourself.

### Rules

Use **Rules** to search and manage protection, automatic quitting and startup changes. Bulk and automatic actions skip system paths and Warden itself. They also skip protected processes and the descendants of Warden or a protected process. Pending signature or ancestry checks can defer a decision. Protecting your terminal also covers its shells and tools while they remain descendants. A protection rule takes precedence over a Block rule. Adding protection does not automatically restore disabled jobs.

If Warden can’t read the saved protection list, it preserves the list and pauses automatic quits, bulk review and new startup changes. You can still undo past startup changes in **Rules**. Restore your Warden preferences from a backup and reopen the app.

| Protection rule | Matches |
|---|---|
| `Spotify`, `com.spotify.client` or **Choose app** | The app and bundled helpers by bundle ID and verified signing team |
| `/opt/homebrew/bin/node` | That executable path |
| `/opt/homebrew/` | Everything under that directory |
| `*node` | Any path containing “node”, a loose match |

Apps without a verified team use their bundle ID and exact location. These rules are also marked loose. Initial protections include installed copies of Claude, iTerm2, Ghostty, 1Password and Karabiner-Elements, plus Karabiner services when present.

- **Enforce** is off by default. Preview affected apps in Rules before enabling it. For newly launched, unprotected regular apps, it requests a normal quit after verification and tells you, including through macOS notifications if you enabled them. Existing apps stay open. Pause from the dashboard or Rules.
- **Stop autostart** targets detected running launch jobs whose current state can be checked. Choose **Disable only** or **Disable and quit**. After a normal quit succeeds, Warden also unloads the job so launchd can’t restart it. A disabled job can remain disabled across restarts. Other startup mechanisms may still launch the app.
- **Block** requests a normal quit for matching processes under your account, including helpers, now and on subsequent launches. An app’s helpers are left to exit with it, because ending them could lose work while it asks you to save. Any that outlive the app get their own request. A program that keeps relaunching adds one alert per outcome every ten minutes. App blocks match the bundle ID, including other copies with that ID. Standalone executables match by path. Warden can disable newly detected user launch jobs. Pausing Enforce leaves Block rules active. Neither feature automatically escalates to force quit.
- **Undo** or **Restore all** removes blocks and re-enables recorded jobs. Restored jobs can run again at login or when registered. Review older entries carefully because earlier releases didn’t record prior state. If restoration is interrupted, use **Retry restore** for unresolved jobs.

Warden runs as your user. Manually changing system launch jobs or quitting another user’s process can require macOS administrator approval. Automatic rules do not request administrator approval in the background.

## Install or build

For a published build, download `Warden-universal.zip` from [Releases](https://github.com/hcohm/Warden/releases), unzip it and move `Warden.app` to `/Applications` or `~/Applications`. Separate `arm64` and `x86_64` archives are available. These alpha builds use ad-hoc signing and have not been notarized. macOS may prevent first launch. Review the build’s origin before allowing it in **System Settings → Privacy & Security**.

### Update

Choose **Settings → Check for updates**. If there’s a newer release, **Update and restart** downloads it, checks it, replaces the app and reopens it. Your history and settings stay. If a check fails, the installed copy stays as it was. Alpha versions are offered every newer release and stable versions only stable ones. Releases up to 0.2.0-alpha.1 have no update button and need replacing by hand once.

Warden checks each download against the checksum GitHub publishes for it. Without Developer ID signing, that means trusting this repository’s GitHub account. macOS treats an updated copy as a new app, so approve **Full Disk Access** again if you use it.

### Build from source

To try the unreleased source, install Xcode or the Command Line Tools. From the repository root, build without replacing an installed copy.

```sh
./build.sh --no-install
open build/Warden.app
```

Running `./build.sh` without options replaces the copy in `~/Applications` and launches it. `./build.sh --release` produces universal, Apple Silicon and Intel archives in `dist/` with `SHA256SUMS.txt`.

To list eligible processes and flags without quitting them, run the dry-mode command after building.

```sh
build/Warden.app/Contents/MacOS/Warden --dump
```

### Tests

```sh
./tests/run.sh --fixtures              # standalone checks with synthetic data and temporary files
./tests/run.sh --render /tmp/warden-ui # offscreen light and dark UI fixtures
./tests/run.sh                         # fixtures and macOS integration tests
```

The macOS workflow runs the isolated fixtures, checks the app in Swift 6 mode and verifies each release archive on pushes and pull requests. After a local `./build.sh --release`, run `./tests/verify-release.sh` to check the archive checksums, signatures and architectures without installing Warden.

To publish a release, raise the versions in `Info.plist` first. `WardenVersion` holds the full version, such as `0.3.0-alpha.1`. Use the tag that `verify-release.sh` prints and attach all three archives. The update button looks for that tag and `Warden-universal.zip`.

The integration suite uses live process and network readings, disposable processes and a temporary launch job. The window and rendering checks need a graphical macOS session. Its PNGs show fictional data for visual inspection.

## Measurement limits

Warden aims to sample processes every two seconds and free space about every 30 seconds. Short-lived processes can be missed. Process CPU comes from the smoothed `ps` reading. Per-process writes and file handles are generally available only for your own processes. File events and open handles give approximate attribution. Brief or shared writes may appear only as folder growth. A free-space change can include activity outside the observed processes.

## Uninstall

1. Pause Enforce and open **Rules → Restore all**. Review the affected jobs and resolve any **Retry restore** entries before removing Warden’s data. Deleting the app alone leaves startup overrides in place.
2. Turn off **Start at login** in Settings. Use **Quit Warden** on the dashboard and delete the app.
3. To remove local records, delete the Warden support folder and log files listed above. To remove preferences, run `defaults delete local.warden.app`.

## Roadmap

Future work includes Developer ID signing and notarization, deeper file attribution, optional visibility into system-daemon writes and network connection rules.

[Changelog](CHANGELOG.md) · [MIT license](LICENSE)
