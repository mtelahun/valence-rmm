# Remote Shell

An interactive shell on one Online Endpoint, in a browser tab. It runs as root on Linux and macOS (`bash`, `sh` or `zsh`) and as SYSTEM on Windows (PowerShell). The CLI has no Remote Shell.

To run something once and keep its output, or run it on many Endpoints, use a [Command](commands-and-scripts.md) instead.

## Open one

1. Open the Endpoint's page and choose **Remote shell**. A new tab opens. Nothing has started yet.
2. Choose **Start shell**.

When the button is disabled, the reason is beside it:

| Reason | What to do |
|---|---|
| **Offline** | Wait for the Endpoint to be Online |
| **Update the Agent to use Remote Shell** | [Update the Agent](agent-updates.md) |
| **Needs Windows 10 1809 or Server 2019** | Nothing: older Windows cannot run one |

An Endpoint can have 5 Remote Shells at a time.

## Who is told

Everyone signed in to the Endpoint gets a Notice with your username when the shell starts and when it ends. No setting turns this off. If someone cannot be told, the shell does not start.

[Security](../security.md#remote-shells) lists who is not told, such as people connected to a Windows Endpoint over SSH.

## In the terminal

- **Copy and paste:** Ctrl+Insert copies the selected text and Shift+Insert pastes; on a Mac, Cmd+C and Cmd+V. Ctrl+C goes to the shell and interrupts what is running.
- **Leave the terminal by keyboard:** Ctrl+Shift+Enter. Tab goes to the shell.
- **Screen readers:** turn on **Screen reader support**.
- **Large pastes:** more than 1 MiB that the shell is not reading ends it.

## When it ends

A Remote Shell ends when you choose **End shell**, type `exit` or close the tab. It also ends:

- after 30 minutes with nothing typed or shown
- when you sign out, your sign-in expires (after 12 hours) or you lose access to the Endpoint
- when the connection to the Server or the Endpoint is lost, or the Server restarts. A lost shell cannot be picked up again.

What you started in it ends too, with some exceptions on Linux and macOS: what still runs in the background when you type `exit`, and programs that leave the shell's session, as with `setsid` or `tmux`.

## What is recorded

The [Audit log](operators-and-access.md#audit-log) shows who opened a Remote Shell, on which Endpoint, from which address, how long it lasted and why it ended. What you type and what the shell shows are not recorded on the Server. The shell itself may keep a history on the Endpoint, as `bash` does.
