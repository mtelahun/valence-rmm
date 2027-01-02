# Endpoints and inventory

Finding Endpoints, reading what they report, and removing them.

## Find Endpoints

**Web UI:** **Endpoints** lists every Endpoint you can access, with filters for Environment, status (Online, Offline), OS (Linux, Windows, macOS), Tag and Compliance, and a hostname search. Click a hostname to open its page.

**CLI:**

```sh
valencermm endpoint list
valencermm endpoint list --env "Home" --offline
valencermm endpoint list --search web --os linux --tag production --compliance behind
```

Most commands that take an Endpoint accept its id or its hostname.

## The Endpoint page

The page has tabs:

| Tab | Shows |
|---|---|
| **Overview** | Compliance and the Agent side by side, whether [remote control asks the person first](remote-shell.md#ask-the-person-first) (a Remote Shell and a [Console Takeover](console-takeover.md#settings) each say), Monitoring charts, watched Services, the live process list, and Run a Command with the Command history |
| **Inventory** | OS, CPU, memory, disks, IP addresses and timezone, from the Agent's latest Inventory |
| **Tags** | The Endpoint's Tags |
| **Scheduled patching** | The next Update window and the last scheduled run ([Patching](patching.md)) |
| **Updates** | Pending Updates, Install, and the Update Install history |
| **Alerts** | Alerts on or off, and this Endpoint's offline, CPU, memory and disk thresholds (empty uses the Environment's); see [Monitoring and alerts](monitoring-and-alerts.md) |
| **Software** | Installed software, with a filter, and on Windows and macOS the Software updates ([Software](software.md)) |

Above the tabs, **Remote shell**, **Take over screen** ([Console Takeover](console-takeover.md)) and **Private desktop** open in a new tab. **Always ask the person first**, on Overview, makes all of them ask on this Endpoint; the Environment has a setting for each: [Remote Shells](remote-shell.md#ask-the-person-first), [takeovers](console-takeover.md#settings) and [Private Desktops](private-desktop.md#who-is-told-and-asked).

**CLI:** `valencermm endpoint show <endpoint>` prints the same facts in one place: Inventory, Compliance, scheduled patching and watched services.

The Agent sends a new Inventory when something changes, checked once an hour.

## Tags

Tags are free-text labels (up to 32 characters, 20 per Endpoint) for filtering.

**Web UI:** the **Tags** tab.

**CLI:**

```sh
valencermm endpoint tag web-01 add production
valencermm endpoint tag web-01 rm production
```

## Revoke or delete an Endpoint

- **Revoke** cuts the Endpoint off: its Agent is disconnected and cannot connect again. The Endpoint and its history stay.
- **Delete** removes the Endpoint. Its Commands stay on record, readable by Admins.

To manage a revoked machine again, install and pair the Agent again: it becomes a new Endpoint.

**Web UI:** **Revoke** and **Delete** at the top of the Endpoint page.

**CLI:**

```sh
valencermm endpoint revoke web-01
valencermm endpoint delete web-01
```
