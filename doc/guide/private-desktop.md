# Private Desktop

A Windows desktop of your own on one Online Endpoint, in a browser tab, over Windows' own Remote Desktop. You sign in with a Windows account. Agents on Windows Server 2022 and 2025 offer it. The CLI has no Private Desktop.

You see your own desktop only, not the programs or files that someone signed in to the computer has open.

## Before the first one

On the Endpoint, once:

- **Turn on Remote Desktop.** The Agent never does that, and never changes the firewall or who may use Remote Desktop.
- **Block the Remote Desktop port from other computers** in the firewall. Turning Remote Desktop on opens it, and the Agent does not need it: it connects from the computer itself.
- **Have an account that may use Remote Desktop:** an administrator, or one you added to its users. Give it a long, random password; [Security](../security.md#private-desktops) says why.

## Open one

1. Open the Endpoint's page and choose **Private desktop**. A new tab opens. Nothing has started yet.
2. Enter the Windows account and its password, and choose **Start**. The first sign-in with an account can take about 30 seconds, and the desktop can stay black for a while after that.

When the button is disabled, the reason is on the line under the Endpoint's name:

| Reason | What to do |
|---|---|
| **Offline** | Wait for the Endpoint to be Online |
| **Update the Agent to use Private Desktop** | [Update the Agent](agent-updates.md) |
| **Needs Windows Server 2022 or 2025** | Nothing: no other system offers one yet |

It does not start with an account that someone is signed in with, unless you opened that session here yourself.

**Two people at a time:** without the Remote Desktop Session Host role, Windows Server lets two signed-in people be connected at once, counting the one at the screen. If both places are taken, one of them must sign out or disconnect first.

If the page says that the password may have reached the Server, change the password of that Windows account.

## On the desktop

- **Leave it by keyboard:** Ctrl+Shift+Enter leaves the desktop and full screen, and moves to the **End** button. Other keys go to the desktop.
- **Full screen:** choose **Full screen**. Esc leaves it.
- The clipboard, files, printers and sound are not shared, and the pointer keeps one shape.

## End it, or close the tab

- **End** signs you out of the computer. Unsaved work is lost. It can take up to 40 seconds. It does not sign out a session someone connected to after your connection closed. If the Agent did not yet know which session was yours when they connected, it signs that session out after 1 hour disconnected; otherwise it never does.
- **Closing the tab** does not sign you out. The session stays on the computer, locked, with its programs running. Start again with the same account within 1 hour to return to it; after that the Agent signs it out.

Losing the connection, and 30 minutes without input, do the same as closing the tab. So does losing access to the Endpoint or signing out of ValenceRMM.

## Who is told, and asked

Everyone signed in to the computer gets a Notice when a Private Desktop starts and when it ends. No setting turns this off. If someone cannot be told, it does not start.

By default a Private Desktop starts without asking. Where a Prompt is required, someone signed in must also agree within 30 seconds. When nobody is signed in there is nobody to ask, and the desktop starts. Either of these requires a Prompt, from the next Private Desktop on:

- **For an Environment** (Admins only): open it and tick **Ask the person before a Private Desktop starts**.
- **For one Endpoint:** on its page, tick **Always ask the person first**, which applies to Remote Shells and Console Takeovers too. Any Operator with access can turn it on; only an Admin can turn it off.

## What is recorded

The [Audit log](operators-and-access.md#audit-log) shows who opened a Private Desktop, on which Endpoint, from which address, with which Windows account, how long it lasted and why it ended. What you do on the desktop is not recorded by ValenceRMM. Windows may keep its own logs.
