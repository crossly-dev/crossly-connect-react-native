//
// The login WebView on iOS: the SDK's own WKWebView, built on the session's fresh store (CrosslyConnectSession.swift).
//
// react-native-webview cannot take a data store (it builds on WKWebsiteDataStore.default(), or a nonPersistent one
// it owns for `incognito`), so <CrosslyConnect> renders this on iOS. It does only what the login needs: load the
// login URL with the partner's user agent, report each navigation (URL + loading) and the WebView's user agent,
// refuse schemes that would leave the proxied WebView, open target=_blank links in place (never a second WKWebView,
// which could get another store), and recover a killed web process.
//
// It builds once `session` and `url` are set, and refuses (onRefused) a session that does not exist or already had a
// WebView: a store with connection history is never handed to a new login.
//
import ExpoModulesCore
import WebKit

final class CrosslyConnectWebView: ExpoView, WKNavigationDelegate, WKUIDelegate {
  let onNavigation = EventDispatcher()
  let onUserAgent = EventDispatcher()
  let onRefused = EventDispatcher()

  var session: String?
  var url: String?
  var userAgent: String?

  private var webView: WKWebView?
  private var builtFor: String?
  private var reportedUserAgent = false
  private var observers: [NSKeyValueObservation] = []

  func buildIfReady() {
    guard let session, let url else { return }
    if builtFor == session {
      webView?.customUserAgent = userAgent
      return
    }
    // A new session on this view (the component normally remounts it): the old WebView goes first.
    tearDown()
    builtFor = session
    guard let login = CrosslyConnectSessions.session(session), login.claim(), let target = URL(string: url) else {
      onRefused(["reason": "session_unusable"])
      return
    }
    let config = WKWebViewConfiguration()
    config.websiteDataStore = login.store
    let view = WKWebView(frame: bounds, configuration: config)
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    view.customUserAgent = userAgent
    view.navigationDelegate = self
    view.uiDelegate = self
    observers = [
      view.observe(\.url, options: [.new]) { [weak self] wv, _ in self?.report(wv) },
      view.observe(\.isLoading, options: [.new]) { [weak self] wv, _ in self?.report(wv) },
    ]
    addSubview(view)
    webView = view
    view.load(URLRequest(url: target))
  }

  private func report(_ wv: WKWebView) {
    guard let current = wv.url?.absoluteString else { return }
    onNavigation(["url": current, "loading": wv.isLoading])
  }

  private func tearDown() {
    observers.forEach { $0.invalidate() }
    observers = []
    webView?.stopLoading()
    webView?.navigationDelegate = nil
    webView?.uiDelegate = nil
    webView?.removeFromSuperview()
    webView = nil
    reportedUserAgent = false
  }

  deinit {
    observers.forEach { $0.invalidate() }
  }

  // Only web schemes load: an app link or custom scheme would leave the proxied WebView.
  func webView(
    _ webView: WKWebView,
    decidePolicyFor navigationAction: WKNavigationAction,
    decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
  ) {
    let scheme = navigationAction.request.url?.scheme?.lowercased() ?? ""
    decisionHandler(["http", "https", "about", "data", "blob"].contains(scheme) ? .allow : .cancel)
  }

  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    guard !reportedUserAgent else { return }
    reportedUserAgent = true
    webView.evaluateJavaScript("navigator.userAgent") { [weak self] value, _ in
      if let ua = value as? String { self?.onUserAgent(["userAgent": ua]) }
    }
  }

  // window.open / target=_blank: load in this WebView, never create a second one.
  func webView(
    _ webView: WKWebView,
    createWebViewWith configuration: WKWebViewConfiguration,
    for navigationAction: WKNavigationAction,
    windowFeatures: WKWindowFeatures
  ) -> WKWebView? {
    if navigationAction.targetFrame == nil {
      webView.load(navigationAction.request)
    }
    return nil
  }

  func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
    webView.reload()
  }
}
