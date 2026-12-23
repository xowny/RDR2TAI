# RDR2TAI

An ASI plugin for Red Dead Redemption 2 (Story Mode, PC). It removes the
startup wait for the Rockstar network, turns off telemetry and crash upload
registration, and adds a few fixes and optional gameplay tweaks.

It is pinned to one game build: **Red Dead Redemption 2 v1.0.1491.50 (Steam)**.
On any other build the plugin loads, logs why it stopped, and changes nothing.

## What it does

Each line below is a setting in `RDR2TAI.ini`, with its default value:

* `NetworkReadyWait`, on. Skips the startup wait for the Rockstar network.
* `Telemetry`, on. Stops the game from sending usage statistics.
* `CrashUpload`, on. Stops the game from queueing crash reports for upload.
* `SuppressHelper`, on. Replaces the Rockstar overlay file with a stand in and
  closes the launcher and support helper processes. Story Mode only.
* `DataFileChecks`, on. A damaged data file fails cleanly instead of crashing
  the game.
* `TextBuilderGuard`, on. Refuses a text append that would write past the end of
  its buffer.
* `SafeTextParsing`, on. Limits text tokens read from game text files to 31
  characters.
* `NightAccuracy`, on. Enemies are less accurate at night. Your own aim is
  untouched.
* `NightSky`, on. Darker nights (moonlight and exposure values).
* `PerfSpinYield`, `ThreadPriorityFix`, `UnknownNativeGuard` and
  `SchedulerOptimizer`, all off. Experimental timing changes.

Every key in `RDR2TAI.ini` has a plain language comment above it, including its
range and what 0 does. Changes take effect the next time the game starts.

Set `Enabled=0` to load the plugin but change nothing, which is a quick way to
check whether a problem comes from this mod.

## Requirements

* Red Dead Redemption 2 on Steam, build 1.0.1491.50, Story Mode.
* An ASI loader installed in the game folder. This was built against the
  Ultimate ASI Loader (`dinput8.dll`).

## Install

1. Copy `RDR2TAI.asi` and `RDR2TAI.ini` into the Red Dead Redemption 2 install
   folder, next to `RDR2.exe`.
2. Start the game in Story Mode.

To uninstall, delete both files. Apart from what `SuppressHelper` does (see
below), nothing outside the game folder is touched.

`build/deploy.ps1` automates the copy and keeps a backup:

```
powershell -ExecutionPolicy Bypass -File build/deploy.ps1
powershell -ExecutionPolicy Bypass -File build/deploy.ps1 -Remove
```

## What the log should say

The plugin writes `RDR2TAI.log` next to the ASI. On a good launch you should
see each enabled feature report `patch applied` or `trampoline installed`, no
`REFUSED` lines for those features, and then:

```
install pass complete; log stays live for the session
```

If a feature reports `REFUSED`, it did nothing for that launch. If you see
`build check: MISMATCH`, the game build is not the pinned one and no patch runs
at all.

## Read this before you install

* **Story Mode only.** Do not use it in Red Dead Online.
* **`SuppressHelper` changes a Rockstar file on disk.** While it is on, the
  plugin replaces `SocialClubD3D12Renderer.dll` in the Rockstar Games Social
  Club folder with a small stand in, and closes any process named
  `Launcher.exe` or `SocialClubHelper.exe` that starts during play. The
  Rockstar launcher repairs its files on the next verify or update. Set
  `SuppressHelper=0` and let the launcher repair itself before starting Red
  Dead Online.
* **`NightAccuracy` and `NightSky` change gameplay and visuals.** Set them to 0
  for the original behaviour.
* **The experimental keys are off by default.** `PerfSpinYield`,
  `ThreadPriorityFix`, `UnknownNativeGuard` and `SchedulerOptimizer` change
  internal timing and are meant for side by side testing only. Leave them at 0.
* The plugin writes a fixed set of changes into game memory while the game
  runs. Before each write it checks the game build and the original bytes at
  that address, and skips the patch when either check fails.

## Build from source

Needs CMake 3.20 or newer, Ninja, clang++ with lld (targeting the MSVC ABI),
and the Windows SDK 10.0.26100 headers and libraries. No C++ standard library
is used. The plugin imports from `kernel32.dll` only.

```
cmake -S . -B build/out -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++
cmake --build build/out
```

The result is `build/out/RDR2TAI.asi`.

## Source layout

* `src/main.cpp`. Entry point, settings, pattern search, patch installers and
  background threads.
* `src/patterns.h`. The pinned constants for build 1.0.1491.50: byte patterns,
  addresses and patch bytes.
* `src/scan.cpp`, `src/scan.h`. Byte pattern scan over code sections, and the
  checked byte patch writer.
* `src/log.cpp`, `src/log.h`. Timestamped log file next to the ASI.
* `src/stub_renderer.h`. Stand in overlay renderer used by `SuppressHelper`.
* `build/deploy.ps1`. Copy to the game folder with a backup, and remove again.
