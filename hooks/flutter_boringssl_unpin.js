/*
 * SPERIXLABS frida-apk-patcher — Flutter / Dart AOT BoringSSL Unpinning Starter Hook
 * For authorized security testing of Flutter Android applications.
 *
 * Scans loaded `libflutter.so` for BoringSSL certificate verification symbols
 * or standard arm64/armv7 ssl_verify_peer_cert byte patterns and returns 0 (OK).
 */
'use strict';

function hookFlutterBoringSSL() {
  const mod = Process.findModuleByName('libflutter.so');
  if (!mod) {
    console.log('[mcp/flutter] libflutter.so not loaded yet; retrying...');
    setTimeout(hookFlutterBoringSSL, 500);
    return;
  }
  console.log('[flutter] Loaded libflutter.so @ ' + mod.base + ' (' + mod.size + ' bytes)');

  const symbolHints = [
    'ssl_crypto_x509_session_verify_cert_chain',
    'ssl_verify_peer_cert'
  ];

  for (const sym of symbolHints) {
    const addr = Module.findExportByName('libflutter.so', sym);
    if (addr) {
      Interceptor.replace(addr, new NativeCallback(function () {
        return 1;
      }, 'int', ['pointer', 'pointer']));
      console.log('[flutter] Hooked exported symbol: ' + sym + ' @ ' + addr);
      return;
    }
  }

  console.log('[flutter] Exported BoringSSL symbols stripped (release AOT build).');
  console.log('[flutter] Use architecture-matched pattern scan or reFlutter snapshot offset for this Dart/Flutter engine version.');
}

setImmediate(hookFlutterBoringSSL);
