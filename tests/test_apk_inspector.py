"""Tests for apk_inspector (Flutter AOT, Hermes HBC, and Native Android APKs)."""

import json
import struct
import zipfile

from apk_inspector import HERMES_MAGIC, format_inspection_json, format_inspection_text, inspect_apk


def _make_apk(path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def test_detects_flutter_aot_and_recommends_boringssl_hook(tmp_path):
    apk = tmp_path / "fintech_flutter.apk"
    _make_apk(
        apk,
        {
            "AndroidManifest.xml": b"binxml",
            "lib/arm64-v8a/libflutter.so": b"\x7fELF",
            "lib/arm64-v8a/libapp.so": b"\x7fELF",
            "assets/flutter_assets/kernel_blob.bin": b"dart",
        },
    )
    info = inspect_apk(apk)
    assert info.framework == "flutter"
    assert info.has_libflutter_so is True
    assert info.has_libapp_so is True
    assert info.abis == ["arm64-v8a"]
    assert info.recommended_patch_mode == "gadget-and-nsc"
    assert info.recommended_hook_profile == "hooks/flutter_boringssl_unpin.js"
    assert "Flutter BoringSSL" in " ".join(info.pinning_signals)


def test_detects_hermes_bytecode_version_and_okhttp_pinning(tmp_path):
    apk = tmp_path / "fintech_rn.apk"
    hermes_hdr = HERMES_MAGIC + struct.pack("<I", 96) + b"\x00" * 32
    _make_apk(
        apk,
        {
            "AndroidManifest.xml": b"binxml",
            "classes.dex": b"dex\n035\x00...Lokhttp3/CertificatePinner;...",
            "lib/arm64-v8a/libhermes.so": b"\x7fELF",
            "lib/armeabi-v7a/libhermes.so": b"\x7fELF",
            "assets/index.android.bundle": hermes_hdr,
            "res/xml/network_security_config.xml": b"binxml",
        },
    )
    info = inspect_apk(apk)
    assert info.framework == "react-native-hermes"
    assert info.hermes_bytecode_version == 96
    assert info.hermes_bundle_path == "assets/index.android.bundle"
    assert info.has_network_security_config is True
    assert info.abis == ["arm64-v8a", "armeabi-v7a"]
    assert info.recommended_patch_mode == "gadget-and-nsc"
    assert info.recommended_hook_profile == "hooks/hermes_okhttp_unpin.js"
    assert "OkHttp CertificatePinner" in info.pinning_signals


def test_detects_plain_native_android_and_formats_outputs(tmp_path):
    apk = tmp_path / "plain_native.apk"
    _make_apk(
        apk,
        {
            "AndroidManifest.xml": b"binxml",
            "classes.dex": b"dex\n035\x00hello",
        },
    )
    info = inspect_apk(apk)
    assert info.framework == "native-android"
    assert info.recommended_patch_mode == "manifest-only"
    assert info.recommended_hook_profile == "hooks/android_generic_unpin.js"
    assert "Framework:        native-android" in format_inspection_text(info)
    parsed = json.loads(format_inspection_json(info))
    assert parsed["framework"] == "native-android"
