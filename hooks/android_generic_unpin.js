/*
 * SPERIXLABS frida-apk-patcher — Generic Android TLS / TrustManager Unpinning Starter Hook
 * For authorized security testing of native Android applications.
 */
'use strict';

Java.perform(function () {
  try {
    const TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
      console.log('[android/conscrypt] Bypassed verifyChain for ' + host);
      return untrustedChain;
    };
  } catch (_) {}

  try {
    const OkPinner = Java.use('okhttp3.CertificatePinner');
    OkPinner.check.overload('java.lang.String', 'java.util.List').implementation = function (host, certs) {
      console.log('[android/okhttp3] Bypassed CertificatePinner for ' + host);
      return;
    };
  } catch (_) {}
});
