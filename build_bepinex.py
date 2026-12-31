"""Build a TSK Android test APK that can update an existing TSKHook-frida install."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile


PACKAGE = "jp.co.fanzagames.twinklestarknightsx_a"
# Both TSKHook-frida 01.03.19 release APKs use this signing certificate.
FRIDA_CERT_SHA256 = "8bb71aa293a6dfec383900bd77406ee60b49dd07687e535120e3dbb679e48f16"
TOOLS = "BepInEx.Android.Tools.zip"
BEPINEX = (TOOLS, "BepInEx.Android.zip", "BepInEx.Android.Launcher-arm64.zip")
FONT = "notosanscjktc-android"
UI = "TSKHook-Localization-Android-zh-TW.zip"
UPDATER = "TSKHook.Updater.dll"
CORE = "TSKHook.dll"
DIST = Path("dist/bepinex")

# These Gitea releases have neither SHA256SUMS.txt nor API asset digests.
TSKHOOK_CHECKSUMS = {
    "v2.0.0": {
        "TSKHook_v2.0.0.zip": "047a2987465e98b2d9f593d5c15bda7bce96ca3ec2c5ebef3260ca913dfeb502",
        UPDATER: "c14257ed4b8184c7fe8eb5d5316bf4470c839649fc597682f1c6b09d5a6fe5dc",
    },
    "v1.2.0": {
        "TSKHook_v1.2.0.zip": "9484d6a9652f53a738fddf169399545baf7b4a1b2f4d2239986b8321086dcbc8",
        UPDATER: "7e202cc8b774fc0ccb1edb187a8fc5be0bd08401a4237b388cf0530c4533cf04",
    },
    "v1.0.0": {
        UI: "737439615db152bb9123a0d13e0f4be390724a22d0715d12b59698e39268a77e",
    },
}


def gitea_base_url():
    server = os.getenv("GITHUB_SERVER_URL", "").rstrip("/")
    base = os.getenv("GITEA_BASE_URL", "").strip().rstrip("/")
    if not base and server != "https://github.com":
        base = server

    # Local checkouts may already have a named Gitea remote.
    if not base and not server and not os.getenv("CI"):
        try:
            remote = subprocess.check_output(
                ["git", "remote", "get-url", "gitea"], cwd=Path(__file__).resolve().parent,
                text=True, stderr=subprocess.DEVNULL,
            )
        except (FileNotFoundError, subprocess.CalledProcessError):
            pass
        else:
            base = remote.strip().rstrip("/").rsplit("/", 2)[0]

    parsed = urlsplit(base)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.query or parsed.fragment):
        raise ValueError("Set GITEA_BASE_URL to the Gitea HTTPS base URL without credentials")
    return base


def publish_apk(source, destination):
    if os.name != "nt":
        source.replace(destination)
        return

    # A rename on Windows retains the private permissions of the build directory.
    # Create the final file beside its destination so it inherits the output ACL.
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        pending = Path(stream.name)
    try:
        shutil.copyfile(source, pending)
        pending.replace(destination)
    finally:
        pending.unlink(missing_ok=True)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def download(url, target, *, missing_ok=False):
    print(f"Downloading {target.name}", flush=True)
    result = subprocess.run(["curl", "-fsSL", "--retry", "3", "--connect-timeout", "20",
                             "--write-out", "%{http_code}", "--output", target, url],
                            capture_output=True, text=True)
    if missing_ok and result.returncode == 22 and result.stdout == "404":
        return False
    if result.returncode:
        # curl's stderr can include the private release host.
        raise OSError(f"Download failed for {target.name} (curl {result.returncode}, HTTP {result.stdout.strip()})")
    return True


def fetch_release(repo, tag, names, work, *, gitea=False):
    if not re.fullmatch(r"v[0-9][0-9A-Za-z._-]*", tag):
        raise ValueError(f"Invalid release tag for {repo}: {tag!r}")

    if gitea:
        base = f"{gitea_base_url()}/{repo}/releases/download/{tag}"
        checksums = TSKHOOK_CHECKSUMS.get(tag) if repo == "TSKModding/TSKHook" else None
        if checksums is None:
            sums = work / "SHA256SUMS.txt"
            download(f"{base}/SHA256SUMS.txt", sums)
            entries = re.findall(r"^([0-9a-f]{64}) [ *](\S+)$", sums.read_text(), re.M)
            checksums = {name: digest for digest, name in entries}
        digests = {name: "sha256:" + digest for name, digest in checksums.items()}
    else:
        base = f"https://github.com/{repo}/releases/download/{tag}"
        metadata = work / "release.json"
        download(f"https://api.github.com/repos/{repo}/releases/tags/{tag}", metadata)
        digests = {item["name"]: item.get("digest") or "" for item in json.loads(metadata.read_bytes())["assets"]}

    def fetch_asset(name, *, missing_ok=False):
        if name not in digests:
            if missing_ok:
                return False
            raise ValueError(f"{repo} {tag} is missing {name}")
        digest = digests[name]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError(f"No SHA-256 published for {repo} {tag} {name}")
        if not download(f"{base}/{name}", work / name, missing_ok=missing_ok):
            return False
        if "sha256:" + sha256(work / name) != digest:
            raise ValueError(f"SHA-256 mismatch for {name}")
        return True

    for name in names:
        if fetch_asset(name, missing_ok=name == UPDATER):
            continue

        archive = f"TSKHook_{tag}.zip"
        print(f"No standalone {UPDATER} available, using {archive}", flush=True)
        fetch_asset(archive)
        extract_updater(work / archive, work)
        if UPDATER in digests and "sha256:" + sha256(work / UPDATER) != digests[UPDATER]:
            raise ValueError(f"SHA-256 mismatch for {UPDATER} in {archive}")


def extract_updater(archive, work):
    # The desktop ZIP also contains a core, fonts and UI files. Only use its updater.
    member = "BepInEx/plugins/" + UPDATER
    with ZipFile(archive) as package:
        if package.namelist().count(member) != 1:
            raise ValueError(f"Expected exactly one {member} in {archive.name}")
        data = package.read(member)
    if not data.startswith(b"MZ"):
        raise ValueError(f"Invalid {UPDATER} in {archive.name}")
    (work / UPDATER).write_bytes(data)
    print(f"Extracted {member} from {archive.name}", flush=True)


def plugin_files(updater_only):
    # The Android updater installs the core and font before loading the plugin.
    if updater_only:
        return {UPDATER: UPDATER}
    return {UPDATER: UPDATER, CORE: CORE, FONT: "font/notosanscjktc"}


def fetch_inputs(args, work):
    fetch_release("EveFC/BepInEx.Android", args.bepinex_tag, BEPINEX, work, gitea=args.gitea)

    plugins = plugin_files(args.updater_only)
    dlls = [name for name in plugins if name.endswith(".dll")]
    fetch_release("TSKModding/TSKHook", args.tskhook_tag, dlls, work, gitea=args.gitea)

    extras = [FONT] if FONT in plugins else []
    if args.bundle_ui:
        extras.append(UI)
    if extras:
        fetch_release("TSKModding/TSKHook", "v1.0.0", extras, work, gitea=args.gitea)


def game_version(aapt, apk):
    badging = subprocess.check_output([aapt, "dump", "badging", apk])
    package = badging.splitlines()[0].decode()
    version = re.search(r" versionName='(\d+\.\d+\.\d+)'", package)
    code = re.search(r" versionCode='(\d+)'", package)
    if not package.startswith(f"package: name='{PACKAGE}' ") or not version or not code:
        raise ValueError(f"Unexpected TSK package or version: {package}")
    return version[1], int(code[1])


def verify_plugins(path, plugins, inputs=None):
    with ZipFile(path) as apk, ZipFile(io.BytesIO(apk.read("assets/bep-runtime.zip"))) as payload:
        payload.getinfo("BepInEx/interop/Assembly-CSharp.dll")
        files = {name.removeprefix("BepInEx/plugins/") for name in payload.namelist()
                 if name.startswith("BepInEx/plugins/") and not name.endswith("/")}
        ui_files = {name for name in files if name.startswith("Localization/")}
        if files - ui_files != set(plugins.values()):
            raise ValueError("Unexpected TSKHook plugin files")
        if ui_files and "Localization/manifest.json" not in ui_files:
            raise ValueError("Missing UI localization manifest")

        if inputs is not None:
            for source, target in plugins.items():
                with payload.open("BepInEx/plugins/" + target) as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != sha256(inputs / source):
                        raise ValueError(f"Packaged plugin differs from {source}")
        return bool(ui_files)


def build(args, work, aapt, signer):
    inputs = args.inputs or work
    if not args.inputs:
        fetch_inputs(args, work)

    apk = args.apk or work / "original.apk"
    if not args.apk:
        download(f"https://dl-app.games.dmm.com/android/{PACKAGE}", apk)
    subprocess.run([*signer, "verify", apk], check=True)
    version = game_version(aapt, apk)
    expected = os.getenv("APK_VERSION")
    if expected and version[0] != expected:
        raise ValueError(f"DMM APK is {version[0]}, expected {expected}")

    with ZipFile(inputs / TOOLS) as archive:
        archive.extractall(work / "tools")

    plugins = plugin_files(args.updater_only)
    plugin_zip = work / "TSKHook.zip"
    with ZipFile(plugin_zip, "w") as archive:
        for source, target in plugins.items():
            archive.write(inputs / source, "BepInEx/plugins/" + target)

    unsigned = work / "unsigned.apk"
    command = [sys.executable, work / "tools/standalone.py", "pack", apk, unsigned,
               "--assets", inputs, "--sdk", args.sdk, "--plugin", plugin_zip]
    if args.unity_libs:
        command.extend(["--unity-libs", args.unity_libs])
    if args.bundle_ui:
        command.extend(["--plugin", inputs / UI])
    subprocess.run(command, check=True)

    if game_version(aapt, unsigned) != version:
        raise ValueError("Game version or version code changed during packaging")
    if verify_plugins(unsigned, plugins, inputs) != args.bundle_ui:
        raise ValueError("Unexpected UI localization payload")
    return unsigned


def sign_release(apk, work, aapt, signer, align, encoded_key, password, updater_only):
    version, code = game_version(aapt, apk)
    bundle_ui = verify_plugins(apk, plugin_files(updater_only))

    key = Path(__file__).with_name("tsk.keystore")
    if encoded_key is not None:
        if not encoded_key.strip():
            raise ValueError("Missing KEYSTORE secret")
        if not password:
            raise ValueError("Missing KEYSTORE_PASSWORD secret")
        key = work / "tsk.keystore"
        key.write_bytes(base64.b64decode("".join(encoded_key.split()), validate=True))
    elif os.getenv("GITHUB_ACTIONS") or os.getenv("GITEA_ACTIONS"):
        raise ValueError("Missing KEYSTORE secret")
    elif not key.is_file():
        raise FileNotFoundError("Missing original TSKHook-frida tsk.keystore")

    signed = work / "signed.apk"
    # With a local keystore, apksigner can prompt for the password interactively.
    command = [*signer, "sign", "--ks", key, "--v4-signing-enabled", "false", "--out", signed]
    env = os.environ.copy()
    if password:
        env["KEYSTORE_PASSWORD"] = password
        command.extend(["--ks-pass", "env:KEYSTORE_PASSWORD"])
    subprocess.run([*command, apk], check=True, env=env)
    result = subprocess.check_output([*signer, "verify", "--print-certs", signed], text=True)
    certs = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]+)$", result, re.M)
    if certs != [FRIDA_CERT_SHA256]:
        raise ValueError("APK signing certificate does not match the TSKHook-frida releases")
    print(f"Verified TSKHook-frida certificate {FRIDA_CERT_SHA256} and version code {code}")
    subprocess.run([align, "-c", "-P", "16", "4", signed], check=True)
    if game_version(aapt, signed) != (version, code):
        raise ValueError("Game version or version code changed during signing")

    variant = "bepinex_ui" if bundle_ui else "bepinex"
    output = DIST / f"tsk_dmm_{version}_{variant}_test.apk"
    publish_apk(signed, output)
    print(f"Created {output} (SHA-256 {sha256(output)})")


def main():
    server = os.getenv("GITHUB_SERVER_URL", "").rstrip("/")
    on_gitea = os.getenv("GITEA_ACTIONS") == "true" or server not in ("", "https://github.com")
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--bepinex-tag", help="BepInEx.Android standalone release tag")
    source.add_argument("--inputs", type=Path, help="Local folder containing runtime ZIPs and plugin files")
    source.add_argument("--sign-only", type=Path, help="Sign a previously packaged TSK BepInEx APK")
    parser.add_argument("--unsigned", action="store_true", help="Defer signing to a separate CI step")
    parser.add_argument("--gitea", action="store_true", default=on_gitea,
                        help="Use Gitea releases and let the bundled updater install the core and font")
    parser.add_argument("--updater-only", action="store_true",
                        help="Let the Android updater install the core and font on first launch")
    parser.add_argument("--tskhook-tag", default="v2.0.0", help="TSKModding/TSKHook release tag")
    parser.add_argument("--bundle-ui", action="store_true", help="Embed the Android zh-TW UI pack")
    parser.add_argument("--apk", type=Path, help="Use a local original TSK APK instead of downloading it")
    parser.add_argument("--unity-libs", type=Path, help="Matching Unity reference ZIP for offline use")
    parser.add_argument("--sdk", type=Path, default=os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT"))
    args = parser.parse_args()
    args.updater_only = args.gitea or args.updater_only
    if not args.sdk:
        parser.error("Set ANDROID_HOME or pass --sdk")
    if args.sign_only and args.unsigned:
        parser.error("--sign-only and --unsigned are mutually exclusive")

    encoded_key = os.environ.pop("KEYSTORE", None)
    password = os.environ.pop("KEYSTORE_PASSWORD", None)
    tools = args.sdk / "build-tools/35.0.1"
    aapt = tools / ("aapt2.exe" if os.name == "nt" else "aapt2")
    align = tools / ("zipalign.exe" if os.name == "nt" else "zipalign")
    signer = ["java", "-jar", tools / "lib/apksigner.jar"]
    DIST.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=DIST) as tmp:
        work = Path(tmp)
        apk = args.sign_only or build(args, work, aapt, signer)
        if args.unsigned:
            publish_apk(apk, DIST / "unsigned.apk")
        else:
            sign_release(apk, work, aapt, signer, align, encoded_key, password, args.updater_only)


if __name__ == "__main__":
    try:
        main()
    except (BadZipFile, KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"TSK test build failed: {error}") from error
