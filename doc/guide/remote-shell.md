# Remote Shell

An interactive shell on one Online Endpoint, in a browser tab. It runs as root on Linux and macOS (`bash`, `sh` or `zsh`) and as SYSTEM on Windows (PowerShell). The CLI has no Remote Shell.

To run something once and keep its output, or run it on many Endpoints, use a [Command](commands-and-scripts.md) instead.

## Open one

1. Open the Endpoint's page and choose **Remote shell**. A new tab opens. Nothing has started yet.
2. Choose **Start shell**, or **Ask and start** if [someone must agree first](#ask-the-person-first).

When the button is disabled, the reason is on the line under the Endpoint's name:

| Reason | What to do |
|---|---|
| **Offline** | Wait for the Endpoint to be Online |
| **Update the Agent to use Remote Shell** | [Update the Agent](agent-updates.md) |
| **The person must be asked first: update the Agent, which cannot** | [Update the Agent](agent-updates.md) |
| **Needs Windows 10 1809 or Server 2019** | Nothing: older Windows cannot run one |

An Endpoint can have 5 Remote Shells at a time.

## Who is told

Everyone signed in to the Endpoint gets a Notice with your username when the shell starts and when it ends. No setting turns this off. If someone cannot be told, the shell does not start.

[Security](../security.md#remote-shells) lists who is not told, such as people connected to a Windows Endpoint over SSH.

## Ask the person first

By default a Remote Shell starts without asking. To require a yes, turn on a Prompt:

- **For an Environment** (Admins only): open it and tick **Ask the person before a Remote Shell starts**.
- **For one Endpoint:** on its page, tick **Always ask the person first**. Any Operator with access can turn this on; only an Admin can turn it off.

Either one is enough. A change applies to the next Remote Shell. A [Console Takeover](console-takeover.md#settings) and a [Private Desktop](private-desktop.md#who-is-told-and-asked) have Environment settings of their own; the Endpoint's covers all three.

Everyone signed in at a desktop is asked at once, with your username. The first answer decides, and No (**Cancel** on Windows, where **OK** means yes) is the default button. The shell does not start when:

- the answer is No, or nobody answers within 30 seconds. A locked Windows PC usually ends this way.
- someone is signed in but cannot be asked. This is so for people signed in only over SSH or at a text terminal, and for everyone on Linux: a Linux Agent cannot ask yet.

If you cancel while waiting, the question stays on a Windows screen for up to 30 seconds, and answering it does nothing. A new question waits behind it, and also behind a Notice that nobody has closed yet, so it can time out without being seen.

When nobody is signed in there is nobody to ask, and the shell starts.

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

The [Audit log](operators-and-access.md#audit-log) shows who opened a Remote Shell, on which Endpoint, from which address, how long it lasted, why it ended, whether a Prompt was required and how it was answered. Changes to the Prompt settings are there too. What you type and what the shell shows are not recorded on the Server. The shell itself may keep a history on the Endpoint, as `bash` does.
