## ccache in CI

The build workflows keep a ccache directory between runs, so monero-project, monero-cpp and monero-c don't get rebuilt from scratch every time. This is what to expect from it and where it stops helping.

### How it's wired

- Each build has its own cache, with the name of the build as key: `ccache-linux-x86_64`, `ccache-linux-arm64`, `ccache-mac-x86_64`, `ccache-mac-arm64`, `ccache-windows`, `ccache-android-arm64` and `ccache-android-x86_64`. The workflows are `build-linux.yml`, `build-macos.yml`, `build-windows.yml` and `build-android.yml`. The tests don't compile, they use what the builds uploaded.
- The directory is `.ccache` in the workspace, and `/root/.ccache` on Linux: that job runs as root in a `debian:12` container, where `github.workspace` is not the path of the workspace. `CCACHE_MAXSIZE` is 1G and the cache is compressed.
- monero-cpp and monero-c get ccache as the compiler launcher, through `CMAKE_CCACHE` (`-DCMAKE_C_COMPILER_LAUNCHER=ccache -DCMAKE_CXX_COMPILER_LAUNCHER=ccache`). monero-project has its own detection of ccache, which is turned off (`-DUSE_CCACHE=OFF`) when the launcher is given, so that it is not wrapped twice.
- What cmake doesn't build goes through ccache another way: on Linux the links of `/usr/lib/ccache` come first in `PATH`, on macOS the ones of `brew --prefix ccache`/libexec (a warning of the run says when they are not there, and the step is not cached), and on Android `CC` and `CXX` are `ccache <compiler>`.
- Each job prints the statistics of ccache in its summary. They are reset after the restore, so they show what that run did.

### Where the cache lives

- Pull requests only restore. Pushes to main save. This is on purpose: the caches of the pull requests would take the quota away from the one that every pull request restores. A tag doesn't save either.
- A cache saved on a branch is only visible to that branch. The caches of main are visible to everyone, so a pull request starts from the one of main.
- There is one entry for each key. The save step (`.github/actions/save-ccache`) deletes the entry of the same key **and of the running ref**, then saves. The ref has to be given: the API of GitHub deletes the entries of that key of every ref otherwise, and a manual run on a branch would take away the one of main. The deletion is a `curl`, not `gh`, because the container of the Linux build has no `gh`.
- The save step runs after the build and after the statistics, and also when the build failed (`!cancelled()`): whatever got compiled is still good.
- The jobs that save need the permission `actions: write` to delete, in the job of the build and in the job of `build.yml` that calls it. A pull request from a fork gets a read-only token, and doesn't save anyway.
- The restore asks for the key, and falls back to the newest entry of `ccache-<name>-`. That prefix is for the entries that were saved with the id of a run in the key, before one entry was kept; once those are gone from the caches of the repository it can be taken out.

### What to look at when it doesn't help

- The first run of a new key has no cache. The next run of main saves one, and the pull requests after it use it.
- GitHub removes the caches that no run has used for 7 days, and the oldest ones when the caches of the repository pass its quota (10 GB). A build that has no cache after a quiet week is what that looks like. The page *Caches* of the repository lists them.
- The Linux job also builds the variants with coverage (`build-coverage/`) and with the sanitizers (`build-sanitizers/`) on pull requests and on main. They compile the sources again with other flags, so they take up the room of the same cache, and the limit of 1G can evict the objects of the plain build.
- Windows: the compiler is pinned (`toolchain` in `bin/msys2_pins.txt`: gcc, binutils and the headers and runtime of mingw-w64), and so are cmake, ccache and expat (`buildtools`). ccache hashes them, and the repository of MSYS2 changes them every few weeks: with the packages of the day, a run after an update of the headers had 4 hits in 198 compiles, and the monero-project step took 19 minutes instead of 1. If the cache of Windows starts to miss, look at the versions in the summary of the job first. To update the pins, change the files and hashes of the group and expect one run without hits.
- A change of the compiler, of the options that the workflow gives to cmake or of the version of a library that is compiled in (OpenSSL, unbound, Boost) misses for what depends on it, which is most of the job when it is Boost.
