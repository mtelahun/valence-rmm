# Software

What is installed on an Endpoint, and on Windows which of it has a newer version available.

## Installed software

The software list the Agent last reported: name, version, publisher, architecture.

**Web UI:** the Endpoint's **Software** tab, under **Installed software**, filtered by name or publisher. To search across Endpoints, go to **Software** in the top bar: type part of a package name, optionally pick an Environment, and tick **Group by version** to count Endpoints per version.

**CLI:**

```sh
valencermm endpoint software web-01 --name openssl
valencermm software search openssl                     # every Endpoint with a matching package
valencermm software search openssl --version 3.0.13-1
valencermm software search openssl --by-version        # Endpoints counted per version
```

The search matches any part of the name, in any case. Admins search every Environment; other Operators only their own.

## Software updates

On Windows Endpoints the Agent asks winget (the Windows Package Manager) which installed applications have a newer version in the winget source, and reports the list: winget id, name, installed and available version. It checks every hour and sends the list when it changes. **Check now** on the Updates tab, or `valencermm updates check`, also re-checks it ([Patching](patching.md)).

Only machine-wide applications from the winget source are listed, and the list is read-only: ValenceRMM does not install them. Linux and macOS Endpoints have no Software updates.

**Web UI:** the Endpoint's **Software** tab, above **Installed software**. It shows nothing until the Agent has reported. If the Endpoint has no winget, it says "winget not available on this Endpoint".

**CLI:**

```sh
valencermm software updates web-01
```

It prints the winget id, name, installed and available version. If winget is not available it says so, and if nothing needs updating it prints "No Software updates.".
