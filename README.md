# frida-ios-dump

A Python tool for decrypting and extracting IPAs from jailbroken iOS devices using Frida.

## Overview

frida-ios-dump injects a Frida script into a running iOS application to read the decrypted binary pages from memory, patches the `LC_ENCRYPTION_INFO` load command to mark the binary as unencrypted, and transfers the result — along with the full app bundle — back to your machine via SCP, producing a ready-to-use IPA.

This is a modernized fork of [AloneMonkey/frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump), which has not been updated in 8+ years. The original codebase was incompatible with Frida 16+ due to several removed and renamed APIs. This fork fixes all of those breaking changes and drops Python 2 support.

## What Changed

- **Frida 16+ compatibility** — `Module.findExportByName(null, name)` and `Process.enumerateModulesSync()` were removed; replaced with `Process.enumerateModules()` iteration
- **NativePointer instance methods** — `Memory.readU32(addr)` style static calls were removed; updated to `addr.readU32()` throughout
- **`Module.ensureInitialized()` removed** — called at script load time; dropped since Foundation is already loaded on attach
- **ObjC initialization race** — spawned processes may not have the ObjC runtime ready; document directory and bundle path now fall back to `getenv("HOME")` and module path derivation
- **Python 3 only** — removed `from __future__` imports and all Python 2 compatibility shims
- **Correct message routing** — `console.log()` messages from Frida arrive as `type=log` with a string payload; the old handler misidentified any log message containing the word "dump" as a dump payload, causing a silent crash and hang

## Requirements

- macOS host
- Jailbroken iPhone with [Frida](https://frida.re/) server installed
- Frida server version must match the Python package version (`frida --version`)
- Python 3.8+

## Installation

```bash
pip3 install -r requirements.txt
```

## Setup

The device must be reachable over SSH. Two common configurations:

**Wi-Fi SSH (direct)**

```bash
# Connect directly to the device IP — pass -H with the device's IP address
```

**USB SSH via iproxy**

```bash
iproxy 2222 22   # forward localhost:2222 → device:22
# use default -H localhost -p 2222
```

## Usage

```
./dump.py [-h] [-l] [-o OUTPUT] [-H HOST] [-p PORT] [-u USER] [-P PASSWORD] [-K KEY] [target]
```

**List installed apps**

```bash
./dump.py -l -H 192.168.1.10
```

**Dump by bundle identifier**

```bash
./dump.py com.example.app -H 192.168.1.10 -u root -P alpine
```

**Dump by display name**

```bash
./dump.py "MyApp" -H 192.168.1.10 -u root -P alpine
```

**Custom output filename**

```bash
./dump.py com.example.app -H 192.168.1.10 -o myapp_decrypted
```

**SSH key authentication**

```bash
./dump.py com.example.app -H 192.168.1.10 -K ~/.ssh/id_rsa
```

## Notes

- If the dump hangs or produces an empty IPA, open the target app on the device before running the tool. Some apps must be fully initialized in the foreground for all binary pages to be mapped into memory.
- Framework binaries inside `Frameworks/` are dumped individually and reassembled into the IPA alongside the main binary.

## Credits

Original project: [AloneMonkey/frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump)
