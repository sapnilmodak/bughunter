/**
 * Frida script — log WebView and JavascriptInterface exposure.
 */
Java.perform(function () {
  try {
    var WebView = Java.use('android.webkit.WebView');
    WebView.addJavascriptInterface.implementation = function (obj, name) {
      console.log('[siorf] WebView.addJavascriptInterface name=' + name + ' obj=' + obj);
      return this.addJavascriptInterface(obj, name);
    };
  } catch (e) {
    console.log('[siorf] WebView hook skipped: ' + e);
  }
  try {
    var WebViewClient = Java.use('android.webkit.WebViewClient');
    WebViewClient.shouldOverrideUrlLoading.overload('android.webkit.WebView', 'android.webkit.WebResourceRequest').implementation = function (view, request) {
      var url = request.getUrl().toString();
      console.log('[siorf] shouldOverrideUrlLoading url=' + url);
      return this.shouldOverrideUrlLoading(view, request);
    };
  } catch (e2) {
    console.log('[siorf] WebViewClient hook skipped: ' + e2);
  }
  console.log('[siorf] webview_hook.js loaded');
});
