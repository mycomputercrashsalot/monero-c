#!/usr/bin/env python3
"""Checks the versions of the dependencies that are fixed by hand, which no ecosystem of Dependabot reads.

    ./bin/check_pins.py              the files agree, and there is no newer release that nobody looked at
    ./bin/check_pins.py --offline    only that the files agree

A pin is the version in the name of the file that a workflow downloads, such as openssl-3.5.10.tar.gz, and in the name of the step that builds it.
Every file that has the pin of a library must have the same version, the README too, whose commands are the ones of the build. When the project of a
library has a newer release, the check fails until the pin follows it, or bin/pins_held.txt names that release with the reason to stay behind.

The MSYS2 packages of bin/msys2_pins.txt and the Debian image of the container jobs change every few weeks and are fixed on purpose, so what is
newer of them is listed and fails nothing. The brew formulae of macOS are checked by the build (packaging/common/check-brew-versions.sh), and the
actions and the packages of the languages are updated by Dependabot.

It reads the releases from the API of GitHub, with GITHUB_TOKEN when it is set (without it GitHub answers 60 requests an hour), and it needs zstd
for the database of MSYS2. The exit status is 1 when something has to be done, and 2 when a server did not answer.
"""
import io
import json
import os
import pathlib
import re
import shutil
# for zstd, which Python reads by itself only since 3.14
import subprocess  # nosec B404
import sys
import tarfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
HELD = "bin/pins_held.txt"
MSYS2_PINS = "bin/msys2_pins.txt"
README = "README.md"
LINUX = ".github/workflows/build-linux.yml"
ANDROID = ".github/workflows/build-android.yml"
MACOS = ".github/workflows/build-macos.yml"
WINDOWS = ".github/workflows/build-windows.yml"
CONTAINERS = (LINUX, ".github/workflows/ci.yml")

VERSION = r"(\d+\.\d+\.\d+)"


def tarball(name, extension):
    return rf"\b{name}-{VERSION}\.{re.escape(extension)}"


def msys2(name):
    return rf"mingw-w64-x86_64-{name}-{VERSION}-"


def step(name, kind="static"):
    """The name of a step of a build, which says the version too."""
    return rf"- name: Install {name} {VERSION} \({kind}\)"


# name, repository on GitHub, the tags of its releases, and where its version is pinned: (pattern, files)
LIBRARIES = (
    # the 3.5 branch is the LTS, which is supported until 2030
    ("openssl", "openssl/openssl", r"openssl-(3\.5\.\d+)",
     [(tarball("openssl", "tar.gz"), (LINUX, ANDROID, MACOS, WINDOWS, README)), (step("OpenSSL"), (LINUX, ANDROID, MACOS, WINDOWS))]),
    # Windows has no unbound of MSYS2: the repository dropped it before 1.26.3, so it builds from source there too
    ("unbound", "NLnetLabs/unbound", rf"release-{VERSION}",
     [(tarball("unbound", "tar.gz"), (LINUX, ANDROID, MACOS, WINDOWS, README)),
      (step("unbound"), (LINUX, ANDROID, MACOS, WINDOWS))]),
    ("expat", "libexpat/libexpat", r"R_(\d+_\d+_\d+)",
     [(tarball("expat", "tar.bz2"), (LINUX, ANDROID, MACOS)), (msys2("expat"), (MSYS2_PINS,)), (step("expat"), (LINUX, ANDROID, MACOS))]),
    # the macOS cross is the only build that takes libevent from source: the native leg has the bottle of brew
    ("libevent", "libevent/libevent", rf"release-{VERSION}-stable",
     [(rf"\blibevent-{VERSION}-stable\.tar\.gz", (MACOS,)), (step("libevent"), (MACOS,))]),
    ("libsodium", "jedisct1/libsodium", rf"{VERSION}-RELEASE",
     [(tarball("libsodium", "tar.gz"), (ANDROID, MACOS)), (msys2("libsodium"), (MSYS2_PINS, README)), (step("libsodium"), (ANDROID, MACOS))]),
    ("zeromq", "zeromq/libzmq", rf"v{VERSION}",
     [(tarball("zeromq", "tar.gz"), (ANDROID, MACOS)), (msys2("zeromq"), (MSYS2_PINS, README)), (step("zeromq"), (ANDROID, MACOS))]),
    # Windows has the Boost of MSYS2, which is another one. The key of the cache of the build has to follow the version
    ("boost", "boostorg/boost", rf"boost-{VERSION}",
     [(r"\bboost_(\d+_\d+_\d+)\.tar\.bz2", (LINUX, ANDROID, MACOS, README)), (rf"key: boost-{VERSION}-", (LINUX, ANDROID, MACOS)),
      (step("boost"), (LINUX, ANDROID, MACOS))]),
    ("libusb", "libusb/libusb", rf"v{VERSION}",
     [(tarball("libusb", "tar.bz2"), (LINUX, MACOS, WINDOWS, README)), (step("libusb", "shared"), (LINUX, MACOS, WINDOWS))]),
    ("hidapi", "libusb/hidapi", rf"hidapi-{VERSION}",
     [(tarball("hidapi", "tar.gz"), (LINUX, MACOS, WINDOWS, README)), (step("hidapi"), (LINUX, MACOS, WINDOWS))]),
)


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def as_numbers(version):
    return tuple(int(part) for part in version.split("."))


def fetch(url, token=None):
    request = urllib.request.Request(url, headers={"User-Agent": "monero-c-check-pins"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        # the URLs are the https ones of this file
        with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
            return response.read()
    except OSError as error:
        print(f"::error title=check_pins::{url} did not answer: {error}")
        sys.exit(2)


def pinned_versions(places, problems, name):
    """Returns {version: [files]} of a library, and adds a problem for a file where its pattern finds nothing."""
    found = {}
    for pattern, files in places:
        for path in files:
            versions = {match.replace("_", ".") for match in re.findall(pattern, read(path))}
            if not versions:
                problems.append(f"{name}: {path} has no pin that matches {pattern}: change the file or bin/check_pins.py")
            for version in versions:
                found.setdefault(version, set()).add(path)
    return found


def held_versions():
    """Returns {name: (version, reason)} of bin/pins_held.txt."""
    held = {}
    for line in read(HELD).splitlines():
        if line.strip() and not line.startswith("#"):
            name, version, reason = line.split(None, 2)
            held[name] = (version, reason)
    return held


def newest_release(repository, tags):
    url = f"https://api.github.com/repos/{repository}/releases?per_page=100"
    releases = json.loads(fetch(url, os.environ.get("GITHUB_TOKEN")))
    versions = [match.group(1).replace("_", ".")
                for release in releases if not release["draft"] and not release["prerelease"]
                for match in [re.fullmatch(tags, release["tag_name"])] if match]
    if not versions:
        print(f"::error title=check_pins::no release of {repository} has a tag like {tags}")
        sys.exit(2)
    return max(versions, key=as_numbers)


def msys2_news():
    """Returns a line for each package of bin/msys2_pins.txt that the repository of MSYS2 has another version of, or no longer has."""
    database = fetch("https://repo.msys2.org/mingw/mingw64/mingw64.db")
    zstd = shutil.which("zstd")
    if zstd is None:
        sys.exit("zstd is needed to read the database of MSYS2")
    # no argument comes from outside
    tar = subprocess.run([zstd, "-dc"], input=database, capture_output=True, check=True).stdout  # nosec B603  # nosemgrep
    repository = {}
    with tarfile.open(fileobj=io.BytesIO(tar), mode="r:") as archive:
        for member in archive:
            if member.name.endswith("/desc"):
                fields = dict(re.findall(r"%(\w+)%\n([^\n]*)", archive.extractfile(member).read().decode("utf-8")))
                repository[fields["NAME"]] = fields["VERSION"]
    lines = []
    for name, version in re.findall(r"(?m)^\S+ [0-9a-f]{64} (mingw-w64-x86_64-.+)-([^-]+-\d+)-any\.pkg\.tar\.zst$", read(MSYS2_PINS)):
        short = name.replace("mingw-w64-x86_64-", "")
        newest = repository.get(name)
        if newest is None:
            lines.append(f"{short} {version}: no longer in the repository")
        elif newest != version:
            lines.append(f"{short} {version}: the repository has {newest}")
    return lines


def debian_image(problems):
    """Returns the digests of the debian:12 image that the container jobs pin."""
    digests = set()
    for path in CONTAINERS:
        digests.update(re.findall(r"debian:12@(sha256:[0-9a-f]{64})", read(path)))
    if len(digests) != 1:
        problems.append(f"debian:12: {len(digests)} digests in {', '.join(CONTAINERS)}, they have to have the same one")
    return digests


def main():
    if sys.argv[1:] not in ([], ["--offline"]):
        sys.exit(__doc__)
    offline = bool(sys.argv[1:])
    problems, rows, notes = [], [], []
    held = held_versions()

    for name in held:
        if name not in [library[0] for library in LIBRARIES]:
            problems.append(f"{HELD}: {name} is not one of the libraries of bin/check_pins.py")

    for name, repository, tags, places in LIBRARIES:
        found = pinned_versions(places, problems, name)
        if len(found) != 1:
            where = "; ".join(f"{version} in {', '.join(sorted(files))}" for version, files in sorted(found.items()))
            problems.append(f"{name}: the files don't agree on the version: {where or 'none'}")
            continue
        pinned = next(iter(found))
        if name in held and as_numbers(held[name][0]) <= as_numbers(pinned):
            problems.append(f"{HELD}: the pin of {name} is {pinned}, remove the line that holds it at {held[name][0]}")
        if offline:
            rows.append((name, pinned, "", ""))
            continue
        newest = newest_release(repository, tags)
        if as_numbers(newest) <= as_numbers(pinned):
            status = "up to date"
        elif held.get(name, ("",))[0] == newest:
            status = f"held: {held[name][1]}"
        else:
            status = "newer release"
            problems.append(f"{name}: {newest} is out and the pin is {pinned} (https://github.com/{repository}/releases). "
                            f"Update it, or name {newest} in {HELD} with the reason to stay")
        rows.append((name, pinned, newest, status))

    digests = debian_image(problems)
    if not offline:
        notes.extend(msys2_news())
        newest = json.loads(fetch("https://hub.docker.com/v2/repositories/library/debian/tags/12"))["digest"]
        if newest not in digests:
            notes.append(f"debian:12 is {newest} on Docker Hub, and the jobs pin another digest")

    for name, pinned, newest, status in rows:
        print(f"{name:<10} pinned {pinned:<8}" + (f" newest {newest:<8} {status}" if newest else ""))
    if notes:
        print("\nnewer, and fixed on purpose:\n  " + "\n  ".join(notes))
    for problem in problems:
        print(f"::error title=pinned version::{problem}" if os.environ.get("GITHUB_ACTIONS") else f"FAIL: {problem}")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and not offline:
        with open(summary, "a", encoding="utf-8") as report:
            report.write("### Pinned versions\n\n| library | pinned | newest | |\n| --- | --- | --- | --- |\n")
            report.writelines(f"| {name} | {pinned} | {newest} | {status} |\n" for name, pinned, newest, status in rows)
            if notes:
                report.write("\nNewer, and fixed on purpose:\n\n" + "".join(f"* {note}\n" for note in notes))

    if problems:
        sys.exit(1)
    print("\nthe pins agree" + ("" if offline else ", and there is no release that nobody looked at"))


if __name__ == "__main__":
    main()
