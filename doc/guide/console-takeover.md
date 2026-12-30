# Console Takeover

See and control the screen of the person signed in at a Windows computer, in a browser tab. The person watches what you do and can stop it at any time. Agents on Windows offer it. The CLI cannot open a takeover.

For work that needs administrator rights, use a [Command](commands-and-scripts.md), a [Remote Shell](remote-shell.md) or a [Private Desktop](private-desktop.md) instead.

## Open one

1. Open the Endpoint's page and choose **Take over screen**. A new tab opens. Nothing has started yet, and the page says whether the person will be asked.
2. Choose **Start**, or **Ask and start** if the person must agree first. While you wait for them, **Cancel** gives up.

When the button is disabled, the reason is on the line under the Endpoint's name:

| Reason | What to do |
|---|---|
| **Offline** | Wait for the Endpoint to be Online |
| **Update the Agent to use Console Takeover** | [Update the Agent](agent-updates.md) |
| **Windows only** | Nothing: no other system offers it yet |

An Endpoint can have one takeover at a time, waiting or open.

## Who is asked and told

By default the person at the screen is asked first. Windows shows them:

> Allow `<your username>` to see and control this screen?
> They will see everything on it. You can stop them at any time.
>
> OK allows it. Cancel refuses.

**OK** allows. **Cancel** is the default button, so a stray Enter or Space refuses, and so does not answering within 30 seconds. A locked computer usually ends this way. When nobody is signed in at the screen there is nothing to take over, and the takeover does not start.

While a takeover runs, a banner with your username and a **Stop** button stays on their screen. Ctrl+Alt+Shift+F12 also stops it, unless another program uses those keys, in which case the banner leaves that text out. Everyone else signed in gets a Notice when it starts and when it ends, and the person at the screen gets the one at the end. If the banner or a Notice cannot be shown, nothing starts. No setting turns the banner or the Notices off.

## On the screen

| Control | What it does |
|---|---|
| **Monitor** | Chooses the monitor, when there is more than one |
| **Size** | **Fit** scales the screen to the page. **Actual size** shows it pixel for pixel, with scroll bars |
| **Send keys** | Alt+Tab, Windows key, Escape, Ctrl+W and Print Screen, which your own computer or browser would otherwise take. Ctrl+W does nothing while Caps Lock is on at the Endpoint, or with a keyboard layout there that has no W |
| **Keyboard: by position / by character** | By position (the default) sends which key you pressed, so the Endpoint's keyboard layout decides what it types. By character sends the character your own layout gives. Choose the button to change |
| **Full screen** | Keeps the controls and messages. Esc leaves it |
| **End** | Ends the takeover. So does closing the tab, which asks first |

Tab goes to the remote screen. To leave the screen by keyboard, press **Ctrl+Shift+Enter**. Screen readers hear each change of state; they cannot read the remote screen itself.

The person at the screen goes first: your pointer does nothing while they move theirs, and for a second after. The clipboard, files and sound are not shared, and there is no Ctrl+Alt+Del.

## Pauses

The picture and your input pause, and resume by themselves:

| The page says | Why |
|---|---|
| **The computer is locked** | Only the same person can unlock it. A [Private Desktop](private-desktop.md) may be what you need: the page links to it where the Endpoint offers one |
| **Waiting for the person at the computer: Windows is asking for permission** | A UAC prompt or Ctrl+Alt+Del screen, which only they can see |
| **Waiting for the person to answer a message** | A question or Notice from ValenceRMM is in front. Your input is dropped, so that you cannot answer it for them |

## What a takeover cannot do

Windows sets these limits.

- **A window running as administrator** ignores your input, and while one is in front, so does everything else, the taskbar included. The page says so. The person at the computer has to use it, close it or put another window in front.
- **UAC prompts, the lock screen and the sign-in screen** cannot be seen or used.
- **Windows credential dialogs** may ignore remote typing since the January 2026 updates.
- **Remote Desktop sessions** cannot be taken over, only the screen at the computer.
- For administrative work, use Commands, a Remote Shell or a Private Desktop.

## Why it ended

| The page says | Meaning |
|---|---|
| You ended the takeover | You chose **End** or **Cancel** |
| The person at the computer stopped it | They chose **Stop** or pressed its keys |
| The person at the computer said no | They refused the question |
| Nobody at the computer answered within 30 seconds | No answer means no |
| Nobody is signed in at the computer's screen | There is no screen of a person to take over |
| The person signed out or switched user, or Remote Desktop took over the screen | Start again: whoever is there now is asked or told anew |
| No key was pressed and the pointer did not move for 30 minutes | Idle |
| The Endpoint could not show the banner or tell the people signed in | So no takeover may run |
| The Endpoint did not start the takeover | It could not start or capture the screen |
| The connection to the Endpoint, or to the Server, was lost | Start again. A lost takeover cannot be picked up |
| You are signed out or no longer have access to this Endpoint | Signing out, an expired sign-in (12 hours), lost access or a Revoked Endpoint |
| More was typed or pointed than the computer could take | Start again |
| The Server did not accept a message from this page | Reload the page and try again |

## Settings

The person is asked when either of these is on. A change applies to the next takeover.

- **For an Environment** (Admins only): **Ask the person before a Console Takeover**, on by default. Turning it off asks you to confirm: people are then no longer asked, only told, and the law or an agreement with staff may require asking. [Find out first](../security.md#console-takeovers).
- **For one Endpoint:** **Always ask the person first** on its page, which applies to Remote Shells and Private Desktops too. Any Operator with access can turn it on; only an Admin can turn it off.

## What is recorded

Nothing seen or done is recorded: no pictures, keys or pointer movement. The [Audit log](operators-and-access.md#audit-log) shows who opened a takeover, on which Endpoint, from which address, how long it lasted, why it ended, how many bytes passed, how many people were notified, the Windows user whose screen it was, and whether they were asked and what they answered. Changes to the settings are there too.

## noVNC

The page draws the screen with [noVNC](https://github.com/novnc/noVNC) 1.7.0, under the MPL-2.0 licence, unmodified. Its source is at that link.
