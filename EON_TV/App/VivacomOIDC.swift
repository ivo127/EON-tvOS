import CryptoKit
import EONKit
import Foundation
import Security

/// Handles Vivacom Bulgaria's external identity provider (`login.vivacom.bg`, WSO2 OIDC
/// authorization code + PKCE) using the published `eontv.bg` OAuth2 web client.
///
/// The flow mirrors the web app and `pvr.eon`:
/// 1. `GET https://api-web.<baseURL>/oauth2/authorize?...` -> 302 chain through Vivacom ID.
/// 2. `POST https://login.vivacom.bg/commonauth` with `usernameUserInput`, `username`, `password`,
///    and `sessionDataKey` -> 302 chain back to `https://eontv.bg/?code=...&state=...&identity_key=...`.
/// 3. `POST https://api-web.<baseURL>/oauth2/token` (`grant_type=authorization_code`) to obtain
///    `access_token`, `refresh_token`, `stream_key`, `stream_un`, and `device_number`.
actor VivacomOIDCClient {
  private static let redirectURI = "https://eontv.bg"
  private static let serialSeedKey = "eon.vivacom.oidc.serialSeed"
  private static let browserUserAgent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
  private static let maxHops = 20

  private let baseURL: String
  private let clientID: String
  private let clientSecret: String
  private let tokenStore: TokenStore
  private let deviceStore: DeviceStore
  private var inFlightRefresh: Task<String, Error>?

  init(
    baseURL: String,
    clientID: String,
    clientSecret: String,
    tokenStore: TokenStore,
    deviceStore: DeviceStore
  ) {
    self.baseURL = baseURL
    self.clientID = clientID
    self.clientSecret = clientSecret
    self.tokenStore = tokenStore
    self.deviceStore = deviceStore
  }

  /// Authenticates against Vivacom ID, exchanges the authorization code for EON tokens, and
  /// stores the session + server-minted device in `TokenStore` and `DeviceStore`.
  func login(username: String, password: String) async throws {
    let verifier = Self.randomURLSafe(byteCount: 32)
    let challenge = Self.sha256URLSafe(verifier)
    let nonce = Self.randomURLSafe(byteCount: 16)
    let state = Self.base64URL(Data("{\"path\":\"/\",\"nonce\":\"\(nonce)\"}".utf8))

    let authorizeQuery = Self.formEncode([
      ("client_id", clientID),
      ("redirect_uri", Self.redirectURI),
      ("response_type", "code"),
      ("state", state),
      ("scope", "openid"),
      ("code_challenge", challenge),
      ("code_challenge_method", "S256"),
    ])
    guard let startURL = URL(string: "https://api-web.\(baseURL)/oauth2/authorize?\(authorizeQuery)") else {
      throw NetworkError.invalidURL
    }

    let config = URLSessionConfiguration.ephemeral
    config.httpShouldSetCookies = true
    config.httpCookieAcceptPolicy = .always
    let delegate = NoRedirectDelegate()
    let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    defer { session.invalidateAndCancel() }

    let callbackURL = try await walkLoginFlow(
      session: session,
      startURL: startURL,
      username: username,
      password: password
    )

    let params = Self.queryParameters(from: callbackURL)
    if let error = params["error"] {
      let description = params["error_description"] ?? error
      throw AuthError.platform(code: error, description: description)
    }
    guard params["state"] == state else {
      throw AuthError.platform(code: "state_mismatch", description: "Vivacom sign-in state mismatch. Please try again.")
    }
    guard let code = params["code"], !code.isEmpty else {
      throw AuthError.platform(code: "missing_code", description: "Vivacom sign-in did not return an authorization code.")
    }
    let identityKey = params["identity_key"] ?? ""
    let serialNumber = oidcSerialSeed() + identityKey

    let tokenBody = Self.formEncode([
      ("grant_type", "authorization_code"),
      ("client_id", clientID),
      ("code", code),
      ("redirect_uri", Self.redirectURI),
      ("code_verifier", verifier),
      ("serial_number", serialNumber),
      ("device_type", "Browser"),
      ("platform_identifier", "web"),
    ])

    let response = try await exchangeToken(formBody: tokenBody)
    try await applySession(response)
  }

  /// Refreshes the Vivacom OAuth2 session on `/oauth2/token`. Concurrent callers coalesce onto
  /// a single network request so rotating refresh tokens are never invalidated by a race.
  func refreshSession() async throws -> String {
    if let existing = inFlightRefresh {
      return try await existing.value
    }
    let task = Task<String, Error> {
      guard let refreshToken = await tokenStore.getRefreshToken(), !refreshToken.isEmpty else {
        throw AuthError.sessionExpired
      }
      let body = Self.formEncode([
        ("grant_type", "refresh_token"),
        ("refresh_token", refreshToken),
        ("client_id", clientID),
      ])
      do {
        let response = try await exchangeToken(formBody: body)
        try await applySession(response)
        return response.accessToken
      } catch AuthError.httpStatus(400), AuthError.httpStatus(401), AuthError.httpStatus(403), AuthError.platform(_, _) {
        throw AuthError.sessionExpired
      }
    }
    inFlightRefresh = task
    defer { inFlightRefresh = nil }
    return try await task.value
  }

  // MARK: - Redirect walk & IdP form submission

  private func walkLoginFlow(
    session: URLSession,
    startURL: URL,
    username: String,
    password: String
  ) async throws -> URL {
    var current = startURL
    var referer: String?
    var submitted = false

    for _ in 0..<Self.maxHops {
      if Self.isCallbackURL(current) {
        return current
      }
      if Self.isLoginPageURL(current) {
        if submitted {
          throw AuthError.badCredentials
        }
        current = try await submitCredentials(
          session: session,
          loginURL: current,
          username: username,
          password: password
        )
        submitted = true
        continue
      }

      var request = URLRequest(url: current)
      request.httpMethod = "GET"
      request.setValue(Self.browserUserAgent, forHTTPHeaderField: "User-Agent")
      request.setValue("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", forHTTPHeaderField: "Accept")
      if let referer {
        request.setValue(referer, forHTTPHeaderField: "Referer")
      }

      let (_, response) = try await session.data(for: request)
      guard let http = response as? HTTPURLResponse else {
        throw NetworkError.unknown
      }
      if (300..<400).contains(http.statusCode),
         let location = http.value(forHTTPHeaderField: "Location"),
         let next = URL(string: location, relativeTo: current)?.absoluteURL
      {
        referer = current.absoluteString
        current = next
        continue
      }
      throw AuthError.platform(
        code: "oidc_http_\(http.statusCode)",
        description: "Vivacom sign-in stopped unexpectedly (HTTP \(http.statusCode))."
      )
    }

    throw AuthError.platform(code: "oidc_redirects", description: "Vivacom sign-in took too many redirects.")
  }

  private func submitCredentials(
    session: URLSession,
    loginURL: URL,
    username: String,
    password: String
  ) async throws -> URL {
    let params = Self.queryParameters(from: loginURL)
    guard let sessionDataKey = params["sessionDataKey"], !sessionDataKey.isEmpty,
          let scheme = loginURL.scheme,
          let host = loginURL.host,
          let commonAuthURL = URL(string: "\(scheme)://\(host)/commonauth")
    else {
      throw AuthError.platform(code: "missing_session_key", description: "Vivacom sign-in session could not be initialized.")
    }

    let origin = "\(scheme)://\(host)"
    var request = URLRequest(url: commonAuthURL)
    request.httpMethod = "POST"
    request.setValue(Self.browserUserAgent, forHTTPHeaderField: "User-Agent")
    request.setValue("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", forHTTPHeaderField: "Accept")
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.setValue(origin, forHTTPHeaderField: "Origin")
    request.setValue(loginURL.absoluteString, forHTTPHeaderField: "Referer")
    request.httpBody = Data(Self.formEncode([
      ("usernameUserInput", username),
      ("username", username),
      ("password", password),
      ("sessionDataKey", sessionDataKey),
      ("tocommonauth", "true"),
    ]).utf8)

    let (_, response) = try await session.data(for: request)
    guard let http = response as? HTTPURLResponse else {
      throw NetworkError.unknown
    }
    if http.statusCode == 403 || http.statusCode == 429 {
      throw AuthError.httpStatus(http.statusCode)
    }
    guard (300..<400).contains(http.statusCode),
          let location = http.value(forHTTPHeaderField: "Location"),
          let next = URL(string: location, relativeTo: commonAuthURL)?.absoluteURL
    else {
      throw AuthError.platform(
        code: "idp_http_\(http.statusCode)",
        description: "Vivacom ID returned an unexpected response (HTTP \(http.statusCode))."
      )
    }

    let nextParams = Self.queryParameters(from: next)
    if nextParams["authFailure"]?.lowercased() == "true" {
      let msg = nextParams["authFailureMsg"] ?? ""
      if msg.contains("locked") {
        throw AuthError.platform(code: "account_locked", description: "Your Vivacom ID account is temporarily locked.")
      }
      throw AuthError.badCredentials
    }
    return next
  }

  // MARK: - Token endpoint

  private nonisolated struct TokenPayload: Decodable, Sendable {
    let accessToken: String
    let refreshToken: String?
    let streamKey: String?
    let streamUn: String?
    let deviceNumber: String?

    enum CodingKeys: String, CodingKey {
      case accessToken = "access_token"
      case refreshToken = "refresh_token"
      case streamKey = "stream_key"
      case streamUn = "stream_un"
      case deviceNumber = "device_number"
    }
  }

  private nonisolated struct OAuthErrorPayload: Decodable, Sendable {
    let error: String?
    let errorDescription: String?

    enum CodingKeys: String, CodingKey {
      case error
      case errorDescription = "error_description"
    }
  }

  private func exchangeToken(formBody: String) async throws -> TokenPayload {
    guard let tokenURL = URL(string: "https://api-web.\(baseURL)/oauth2/token") else {
      throw NetworkError.invalidURL
    }
    let basic = Data("\(clientID):\(clientSecret)".utf8).base64EncodedString()
    var request = URLRequest(url: tokenURL)
    request.httpMethod = "POST"
    request.setValue(Self.browserUserAgent, forHTTPHeaderField: "User-Agent")
    request.setValue("application/json, text/plain, */*", forHTTPHeaderField: "Accept")
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.setValue("Basic \(basic)", forHTTPHeaderField: "Authorization")
    request.setValue(Self.redirectURI, forHTTPHeaderField: "Origin")
    request.setValue("\(Self.redirectURI)/", forHTTPHeaderField: "Referer")
    request.httpBody = Data(formBody.utf8)

    let (data, response) = try await URLSession.shared.data(for: request)
    guard let http = response as? HTTPURLResponse else {
      throw NetworkError.unknown
    }
    guard (200..<300).contains(http.statusCode) else {
      if let err = try? JSONDecoder().decode(OAuthErrorPayload.self, from: data),
         let code = err.error, !code.isEmpty
      {
        throw AuthError.platform(code: code, description: err.errorDescription ?? code)
      }
      throw AuthError.httpStatus(http.statusCode)
    }

    do {
      return try JSONDecoder().decode(TokenPayload.self, from: data)
    } catch {
      throw NetworkError.decodingError
    }
  }

  private func applySession(_ payload: TokenPayload) async throws {
    let existingRefresh = await tokenStore.getRefreshToken()
    await tokenStore.save(
      accessToken: payload.accessToken,
      refreshToken: payload.refreshToken ?? existingRefresh
    )
    if let streamKey = payload.streamKey, !streamKey.isEmpty,
       let streamUn = payload.streamUn, !streamUn.isEmpty
    {
      await tokenStore.saveStreamKeys(streamKey: streamKey, streamUn: streamUn)
    }
    let issuer = await MainActor.run { ClientIdentity.smartTV }
    await tokenStore.saveIssuer(issuer)

    if let deviceNumber = payload.deviceNumber, !deviceNumber.isEmpty {
      let device = await MainActor.run {
        Device(deviceId: 0, deviceNumber: deviceNumber, friendlyId: "Apple TV (Vivacom ID)")
      }
      await deviceStore.save(device)
    }
  }

  // MARK: - Helpers

  private func oidcSerialSeed() -> String {
    let defaults = UserDefaults.standard
    if let existing = defaults.string(forKey: Self.serialSeedKey), existing.count == 35 {
      return existing
    }
    let alphabet = Array("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
    var bytes = [UInt8](repeating: 0, count: 35)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    let seed = String(bytes.map { alphabet[Int($0) % alphabet.count] })
    defaults.set(seed, forKey: Self.serialSeedKey)
    return seed
  }

  private static func isCallbackURL(_ url: URL) -> Bool {
    guard let callbackBase = URL(string: redirectURI) else { return false }
    guard url.scheme?.lowercased() == callbackBase.scheme?.lowercased(),
          url.host?.lowercased() == callbackBase.host?.lowercased()
    else { return false }
    let params = queryParameters(from: url)
    return params["code"] != nil || params["error"] != nil
  }

  private static func isLoginPageURL(_ url: URL) -> Bool {
    let params = queryParameters(from: url)
    guard let key = params["sessionDataKey"], !key.isEmpty else { return false }
    let path = url.path.lowercased()
    return !path.contains("oauth2/authorize") && !path.contains("commonauth")
  }

  private static func queryParameters(from url: URL) -> [String: String] {
    guard let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems else {
      return [:]
    }
    var result: [String: String] = [:]
    for item in items where result[item.name] == nil {
      result[item.name] = item.value ?? ""
    }
    return result
  }

  private static func formEncode(_ pairs: [(String, String)]) -> String {
    let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    return pairs.map { key, value in
      let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
      let v = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
      return "\(k)=\(v)"
    }.joined(separator: "&")
  }

  private static func randomURLSafe(byteCount: Int) -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    _ = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    return base64URL(Data(bytes))
  }

  private static func sha256URLSafe(_ value: String) -> String {
    let digest = SHA256.hash(data: Data(value.utf8))
    return base64URL(Data(digest))
  }

  private static func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}

/// Prevents `URLSession` from following HTTP 3xx redirects automatically so `VivacomOIDCClient`
/// can inspect each hop and capture `sessionDataKey` and the `eontv.bg` callback URL.
private nonisolated final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  nonisolated func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }
}

/// Attaches the stored Vivacom OAuth2 bearer token and refreshes transparently via `/oauth2/token`
/// when an API endpoint responds with HTTP 401.
final class VivacomAuthInterceptor: Interceptor {
  private let tokenStore: TokenStore
  private let oidc: VivacomOIDCClient

  init(tokenStore: TokenStore, oidc: VivacomOIDCClient) {
    self.tokenStore = tokenStore
    self.oidc = oidc
  }

  func interceptRequest(_ request: URLRequest) async throws -> URLRequest {
    guard request.value(forHTTPHeaderField: "Authorization") == nil,
          request.url?.host != "broker.global.united.cloud"
    else {
      return request
    }
    var updated = request
    if let token = await tokenStore.getAccessToken(), !token.isEmpty {
      updated.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    }
    return updated
  }

  func interceptResponse(
    _ data: Data,
    _ response: URLResponse,
    for request: URLRequest
  ) async throws -> (Data, URLResponse) {
    guard let http = response as? HTTPURLResponse,
          http.statusCode == 401,
          request.url?.host != "broker.global.united.cloud",
          !(request.url?.path.contains("/oauth") ?? false),
          await tokenStore.getRefreshToken() != nil
    else {
      return (data, response)
    }

    let newAccessToken = try await oidc.refreshSession()
    var retry = request
    retry.setValue("Bearer \(newAccessToken)", forHTTPHeaderField: "Authorization")
    return try await URLSession.shared.data(for: retry)
  }
}

/// `AuthRepository` wrapper that signs Vivacom Bulgaria subscribers in via Vivacom ID OIDC + PKCE.
final class VivacomAuthRepository: AuthRepository {
  private let fallback: AuthRepository
  private let loginService: LoginService
  private let deviceStore: DeviceStore
  private let oidc: VivacomOIDCClient

  init(
    fallback: AuthRepository,
    loginService: LoginService,
    deviceStore: DeviceStore,
    oidc: VivacomOIDCClient
  ) {
    self.fallback = fallback
    self.loginService = loginService
    self.deviceStore = deviceStore
    self.oidc = oidc
  }

  func login(username: String, password: String) async throws -> Household {
    try await oidc.login(username: username, password: password)
    return try await loginService.getHousehold()
  }

  func requestOneTimeCode() async throws -> OneTimeCode {
    try await fallback.requestOneTimeCode()
  }

  func login(oneTimeCode: OneTimeCode) async throws -> Household {
    try await fallback.login(oneTimeCode: oneTimeCode)
  }

  func getHousehold() async throws -> Household {
    try await fallback.getHousehold()
  }

  func registeredDevice() async -> Device? {
    await deviceStore.registration()
  }
}
