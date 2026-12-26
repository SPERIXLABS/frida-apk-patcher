/*
 * SPERIXLABS frida-apk-patcher — React Native / Hermes + OkHttp3 Unpinning Starter Hook
 * For authorized security testing of React Native / Hermes Android applications.
 */
'use strict';

Java.perform(function () {
  try {
    const CertificatePinner = Java.use('okhttp3.CertificatePinner');
    CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function (host, certs) {
      console.log('[hermes/okhttp3] Bypassed CertificatePinner.check(List) for ' + host);
      return;
    };
    try {
      CertificatePinner.check$okhttp.implementation = function (host, fn) {
        console.log('[hermes/okhttp3] Bypassed CertificatePinner.check$okhttp for ' + host);
        return;
      };
    } catch (_) {}
  } catch (e) {
    console.log('[hermes/okhttp3] okhttp3.CertificatePinner not present: ' + e);
  }

  try {
    const TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
      console.log('[hermes/conscrypt] Bypassed TrustManagerImpl.verifyChain for ' + host);
      return untrustedChain;
    };
  } catch (_) {}
});
