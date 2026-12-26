"""Adversarial, edge-case, and Frida hook syntax tests for frida-apk-patcher."""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import zipfile
import pytest

from apk_inspector import HERMES_MAGIC, inspect_apk

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _make_apk(path: pathlib.Path, entries: dict[str, bytes]) -> pathlib.Path:
    with zipfile.ZipFile(path, "w") as zf:
        for k, v in entries.items():
            zf.writestr(k, v)
    return path


def test_missing_apk_raises_file_not_found(tmp_path: pathlib.Path):
    with pytest.raises(FileNotFoundError):
        inspect_apk(tmp_path / "does-not-exist.apk")


def test_corrupt_and_truncated_apk_raises_value_error(tmp_path: pathlib.Path):
    bad = tmp_path / "corrupt.apk"
    bad.write_bytes(b"NOT_A_ZIP_HEADER_AT_ALL_1234567890")
    with pytest.raises(ValueError, match="Invalid or corrupted APK"):
        inspect_apk(bad)


def test_empty_apk_defaults_to_native_manifest_only(tmp_path: pathlib.Path):
    apk = _make_apk(tmp_path / "empty.apk", {})
    info = inspect_apk(apk)
    assert info.framework == "native-android"
    assert info.abis == []
    assert info.recommended_patch_mode == "manifest-only"
    assert info.has_network_security_config is False


def test_multi_abi_flutter_and_cronet_detection(tmp_path: pathlib.Path):
    apk = _make_apk(
        tmp_path / "multi.apk",
        {
            "lib/arm64-v8a/libflutter.so": b"\x7fELF",
            "lib/armeabi-v7a/libapp.so": b"\x7fELF",
            "lib/x86_64/libcronet.so": b"\x7fELF",
            "res/xml/network_security_config.xml": b"<network-security-config/>",
        },
    )
    info = inspect_apk(apk)
    assert info.framework == "flutter"
    assert info.abis == ["arm64-v8a", "armeabi-v7a", "x86_64"]
    assert info.has_network_security_config is True
    assert any("cronet" in s.lower() for s in info.pinning_signals)


def test_xamarin_and_hybrid_webview_detection(tmp_path: pathlib.Path):
    xam = _make_apk(tmp_path / "xam.apk", {"assemblies/App.dll": b"MZ"})
    assert inspect_apk(xam).framework == "xamarin"

    cap = _make_apk(tmp_path / "cap.apk", {"assets/public/index.html": b"<html></html>"})
    assert inspect_apk(cap).framework == "hybrid-webview"


def test_short_or_invalid_hermes_bundle_ignored_gracefully(tmp_path: pathlib.Path):
    apk = _make_apk(
        tmp_path / "rn_js.apk",
        {
            "assets/index.android.bundle": b"console.log('plain js');",
            "lib/arm64-v8a/libreactnativejni.so": b"\x7fELF",
        },
    )
    info = inspect_apk(apk)
    assert info.framework == "react-native-js"
    assert info.hermes_bytecode_version is None

    trunc = _make_apk(tmp_path / "trunc_hbc.apk", {"assets/app.hbc": HERMES_MAGIC[:6]})
    assert inspect_apk(trunc).hermes_bytecode_version is None


def test_all_frida_hook_scripts_are_valid_javascript():
    hooks = sorted((REPO_ROOT / "hooks").glob("*.js"))
    assert len(hooks) >= 3, "Expected at least 3 starter Frida hooks"
    node_bin = shutil.which("node")
    for h in hooks:
        content = h.read_text(encoding="utf-8")
        assert content.strip(), f"Empty hook file: {h.name}"
        if node_bin:
            proc = subprocess.run([node_bin, "--check", str(h)], capture_output=True, text=True)
            assert proc.returncode == 0, f"JS syntax error in {h.name}: {proc.stderr}"
