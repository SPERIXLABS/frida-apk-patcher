#!/usr/bin/env python3
"""Static APK runtime & Network Security Config inspector for frida-apk-patcher.

Inspects authorized customer APKs (without apktool decoding) to detect:
  - Flutter / Dart AOT (`libapp.so`, `libflutter.so`, `assets/flutter_assets/`)
  - React Native Hermes (`.hbc` magic header + version, `libhermes.so`, `libreactnativejni.so`)
  - Xamarin / .NET MAUI, Capacitor / Cordova / Ionic, or Native Android
  - Shipped native ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`)
  - Existing Network Security Config XML & TLS pinning indicators
  - Recommended patching mode and Frida hook profile (`hooks/*.js`)
"""

from __future__ import annotations

import json
import pathlib
import struct
import zipfile
from dataclasses import asdict, dataclass, field

# Official Hermes bytecode magic: 0x1F1903C103BC1FC6 (little-endian)
HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"


@dataclass
class ApkInspection:
    apk_path: str
    framework: str  # flutter | react-native-hermes | react-native-js | xamarin | hybrid-webview | native-android
    abis: list[str] = field(default_factory=list)
    has_libapp_so: bool = False
    has_libflutter_so: bool = False
    has_flutter_assets: bool = False
    has_libhermes_so: bool = False
    hermes_bundle_path: str | None = None
    hermes_bytecode_version: int | None = None
    has_network_security_config: bool = False
    network_security_config_paths: list[str] = field(default_factory=list)
    pinning_signals: list[str] = field(default_factory=list)
    recommended_patch_mode: str = "manifest-only"
    recommended_hook_profile: str = "hooks/android_generic_unpin.js"
    operator_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _detect_hermes_bundle(zf: zipfile.ZipFile, names: list[str]) -> tuple[str | None, int | None]:
    candidates = [
        n
        for n in names
        if n.endswith(".hbc")
        or n.endswith("index.android.bundle")
        or (n.startswith("assets/") and n.endswith(".bundle"))
    ]
    for name in candidates:
        try:
            with zf.open(name) as fh:
                hdr = fh.read(12)
        except Exception:
            continue
        if len(hdr) >= 12 and hdr[:8] == HERMES_MAGIC:
            version = struct.unpack("<I", hdr[8:12])[0]
            return name, version
    return None, None


def _scan_dex_pinning_markers(zf: zipfile.ZipFile, names: list[str]) -> list[str]:
    markers = {
        b"okhttp3/CertificatePinner": "OkHttp CertificatePinner",
        b"Lokhttp3/CertificatePinner;": "OkHttp CertificatePinner",
        b"TrustKit": "TrustKit SSL Pinning",
        b"org/conscrypt": "Conscrypt TLS Provider",
        b"CronetEngine": "Cronet Native TLS Stack",
    }
    found: set[str] = set()
    dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
    for dex in dex_files[:6]:
        try:
            data = zf.read(dex)
        except Exception:
            continue
        for needle, label in markers.items():
            if needle in data:
                found.add(label)
    return sorted(found)


def inspect_apk(apk_path: str | pathlib.Path) -> ApkInspection:
    """Inspect an authorized APK zip archive and recommend the Frida patching/hook profile."""
    p = pathlib.Path(apk_path)
    if not p.is_file():
        raise FileNotFoundError(f"APK not found: {p}")

    try:
        zf_ctx = zipfile.ZipFile(p, "r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid or corrupted APK archive: {p}") from exc

    with zf_ctx as zf:
        names = zf.namelist()
        abis: set[str] = set()
        has_libapp = False
        has_libflutter = False
        has_flutter_assets = False
        has_libhermes = False
        has_rn_jni = False
        has_xamarin = False
        has_webview_hybrid = False
        nsc_paths: list[str] = []
        pinning_signals: set[str] = set()

        for n in names:
            if n.startswith("lib/") and n.endswith(".so"):
                parts = n.split("/")
                if len(parts) >= 3:
                    abis.add(parts[1])
                base = parts[-1]
                if base == "libapp.so":
                    has_libapp = True
                elif base == "libflutter.so":
                    has_libflutter = True
                    pinning_signals.add("Flutter BoringSSL (ignores Android user CAs)")
                elif base == "libhermes.so":
                    has_libhermes = True
                elif base in ("libreactnativejni.so", "libreactnative.so"):
                    has_rn_jni = True
                elif "cronet" in base.lower():
                    pinning_signals.add("Native libcronet TLS stack")
                elif "boringssl" in base.lower():
                    pinning_signals.add("Embedded BoringSSL shared library")
            elif n.startswith("assets/flutter_assets/"):
                has_flutter_assets = True
            elif n.startswith("assemblies/") and n.endswith(".dll"):
                has_xamarin = True
            elif n.startswith("assets/public/") or n.startswith("assets/www/"):
                has_webview_hybrid = True
            elif n.startswith("res/xml/") and "network" in n.lower() and "security" in n.lower():
                nsc_paths.append(n)

        hermes_path, hermes_ver = _detect_hermes_bundle(zf, names)
        for sig in _scan_dex_pinning_markers(zf, names):
            pinning_signals.add(sig)

    # Determine primary framework
    if has_libapp or has_libflutter or has_flutter_assets:
        framework = "flutter"
    elif has_libhermes or hermes_path is not None:
        framework = "react-native-hermes"
    elif has_rn_jni or "assets/index.android.bundle" in names:
        framework = "react-native-js"
    elif has_xamarin:
        framework = "xamarin"
    elif has_webview_hybrid:
        framework = "hybrid-webview"
    else:
        framework = "native-android"

    notes: list[str] = []
    if framework == "flutter":
        patch_mode = "gadget-and-nsc"
        hook_profile = "hooks/flutter_boringssl_unpin.js"
        notes.append(
            "Flutter Dart AOT detected (libflutter.so/libapp.so): Flutter compiles BoringSSL statically and ignores Android Network Security Config user CAs."
        )
        notes.append(
            "Use Frida Gadget + hooks/flutter_boringssl_unpin.js (or reFlutter) and route proxy traffic via invisible proxy / VPN (e.g. ProxyMe)."
        )
    elif framework == "react-native-hermes":
        patch_mode = "gadget-and-nsc" if pinning_signals else "manifest-only"
        hook_profile = "hooks/hermes_okhttp_unpin.js"
        ver_str = f"v{hermes_ver}" if hermes_ver is not None else "detected"
        notes.append(
            f"React Native Hermes bytecode ({ver_str}) detected: Android networking uses OkHttp/Conscrypt while JS business logic is compiled to Hermes HBC."
        )
        notes.append(
            "Patch Network Security Config first; attach hooks/hermes_okhttp_unpin.js if OkHttp CertificatePinner is active."
        )
    else:
        patch_mode = "gadget-and-nsc" if pinning_signals else "manifest-only"
        hook_profile = "hooks/android_generic_unpin.js"
        if pinning_signals:
            notes.append(
                "Custom TLS pinning indicators detected; inject Frida Gadget and run hooks/android_generic_unpin.js alongside NSC patching."
            )
        else:
            notes.append(
                "No custom native pinning stack detected; --manifest-only zip surgery is typically sufficient for MITM proxy inspection."
            )

    if not nsc_paths:
        notes.append("No existing res/xml/*network*security* file found; zip surgery will inject a debug user-CA Network Security Config.")

    return ApkInspection(
        apk_path=str(p),
        framework=framework,
        abis=sorted(abis),
        has_libapp_so=has_libapp,
        has_libflutter_so=has_libflutter,
        has_flutter_assets=has_flutter_assets,
        has_libhermes_so=has_libhermes,
        hermes_bundle_path=hermes_path,
        hermes_bytecode_version=hermes_ver,
        has_network_security_config=bool(nsc_paths),
        network_security_config_paths=sorted(nsc_paths),
        pinning_signals=sorted(pinning_signals),
        recommended_patch_mode=patch_mode,
        recommended_hook_profile=hook_profile,
        operator_notes=notes,
    )


def format_inspection_text(info: ApkInspection) -> str:
    lines = [
        f"APK Inspection: {info.apk_path}",
        f"  Framework:        {info.framework}",
        f"  Native ABIs:      {', '.join(info.abis) if info.abis else 'none (pure DEX)'}",
        f"  Flutter AOT:      libflutter={info.has_libflutter_so}, libapp={info.has_libapp_so}, assets={info.has_flutter_assets}",
        f"  Hermes Runtime:   libhermes={info.has_libhermes_so}, bundle={info.hermes_bundle_path or 'none'}, hbc_version={info.hermes_bytecode_version}",
        f"  Existing NSC XML: {info.has_network_security_config} ({', '.join(info.network_security_config_paths) or 'none'})",
        f"  Pinning Signals:  {', '.join(info.pinning_signals) if info.pinning_signals else 'none detected'}",
        f"  Recommended Mode: {info.recommended_patch_mode}",
        f"  Hook Profile:     {info.recommended_hook_profile}",
        "  Operator Notes:",
    ]
    for n in info.operator_notes:
        lines.append(f"    - {n}")
    return "\n".join(lines)


def format_inspection_json(info: ApkInspection) -> str:
    return json.dumps(info.to_dict(), indent=2)
