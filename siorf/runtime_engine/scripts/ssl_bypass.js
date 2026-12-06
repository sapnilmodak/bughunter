/**
 * Frida script — SSL pinning bypass patterns (educational / authorized testing only).
 * Use only on applications and environments you are permitted to test.
 */
Java.perform(function () {
  try {
    var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocsp, tlsSct) {
      console.log('[siorf] TrustManagerImpl.verifyChain bypass for host=' + host);
      return untrustedChain;
    };
  } catch (e) {
    console.log('[siorf] TrustManagerImpl hook skipped: ' + e);
  }
  try {
    var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
    HttpsURLConnection.setDefaultHostnameVerifier.implementation = function (v) {
      console.log('[siorf] setDefaultHostnameVerifier');
      return this.setDefaultHostnameVerifier(v);
    };
  } catch (e2) {
    console.log('[siorf] HttpsURLConnection hook skipped: ' + e2);
  }
  console.log('[siorf] ssl_bypass.js loaded');
});
