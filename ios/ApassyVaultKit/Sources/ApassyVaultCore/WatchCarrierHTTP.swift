import Foundation
import Security
import Synchronization

struct CarrierReply: Sendable { let status: Int; let body: Data }

protocol CarrierHTTP: Sendable {
    func request(method: String, path: String, body: Data, timeoutMS: UInt64,
                 cancellation: CarrierCancellation) throws -> CarrierReply
}

final class CarrierCancellation: Sendable {
    private struct State { var cancelled = false; var action: (@Sendable () -> Void)? }
    private let state = Mutex(State())
    var isCancelled: Bool { state.withLock { $0.cancelled } }
    func register(_ action: @escaping @Sendable () -> Void) {
        let ended = state.withLock { state in
            if state.cancelled { return true }
            state.action = action
            return false
        }
        if ended { action() }
    }
    func clear() { state.withLock { $0.action = nil } }
    func cancel() {
        let action = state.withLock { state in
            state.cancelled = true
            let action = state.action
            state.action = nil
            return action
        }
        action?()
    }
}

/// Ordinary HTTPS only, including on standalone Watch Wi-Fi/LTE. No streaming task,
/// WebSocket, proxy override, redirect, cookie jar or account Authorization header.
final class WatchCarrierHTTP: CarrierHTTP {
    private let config: WatchCarrierConfiguration
    private let session: URLSession
    init(config: WatchCarrierConfiguration) {
        self.config = config
        let settings = URLSessionConfiguration.ephemeral
        settings.urlCache = nil; settings.httpCookieStorage = nil; settings.urlCredentialStorage = nil
        settings.httpShouldSetCookies = false; settings.httpCookieAcceptPolicy = .never
        settings.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        settings.allowsCellularAccess = true
        settings.waitsForConnectivity = true
        settings.timeoutIntervalForResource = 120
        settings.tlsMinimumSupportedProtocolVersion = .TLSv13
        // System proxies preserve the paired-phone route; independent Wi-Fi/LTE also work
        // through the supported URLSession API. Device acceptance remains a separate check.
        session = URLSession(configuration: settings)
    }
    deinit { session.invalidateAndCancel() }

    func request(method: String, path: String, body: Data, timeoutMS: UInt64,
                 cancellation: CarrierCancellation) throws -> CarrierReply {
        guard (method == "POST" && ["/v1/tls-carrier", "/v1/tls-carrier/step"].contains(path))
            || (method == "DELETE" && path == "/v1/tls-carrier"),
            body.count <= 100 * 1024, timeoutMS > 0 else { throw CarrierFailure.invalid }
        if cancellation.isCancelled { throw CarrierFailure.cancelled }
        var request = URLRequest(url: URL(string: config.carrierOrigin + path)!)
        request.httpMethod = method; request.httpBody = body; request.httpShouldHandleCookies = false
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.timeoutInterval = Double(min(timeoutMS, 120_000)) / 1000
        let exchange = CarrierExchange(config: config)
        let task = session.dataTask(with: request)
        task.delegate = exchange
        cancellation.register { exchange.finish(.failure(.cancelled)); task.cancel() }
        defer { cancellation.clear() }
        if !cancellation.isCancelled { task.resume() }
        if exchange.done.wait(timeout: .now() + .milliseconds(Int(min(timeoutMS, 120_000)))) == .timedOut {
            exchange.finish(.failure(.transport)); task.cancel()
        }
        return try exchange.answer()
    }
}

private final class CarrierExchange: NSObject, URLSessionDataDelegate, Sendable {
    let done = DispatchSemaphore(value: 0)
    private let config: WatchCarrierConfiguration
    private struct State {
        var status: Int?
        var body = Data()
        var result: Result<CarrierReply, CarrierFailure>?
    }
    private let state = Mutex(State())
    init(config: WatchCarrierConfiguration) { self.config = config }
    func finish(_ result: Result<CarrierReply, CarrierFailure>) {
        let first = state.withLock { state in
            guard state.result == nil else { return false }
            state.result = result
            state.body.removeAll(keepingCapacity: false)
            return true
        }
        if first { done.signal() }
    }
    func answer() throws -> CarrierReply {
        try state.withLock { state in
            guard let result = state.result else { throw CarrierFailure.transport }
            return try result.get()
        }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let expected = URLComponents(string: config.carrierOrigin)!
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
            space.host.lowercased() == expected.host, space.port == (expected.port ?? 443),
            let trust = space.serverTrust, CorePin.leafMatches(trust, pin: config.carrierLeafSHA256)
        else { finish(.failure(.invalid)); completionHandler(.cancelAuthenticationChallenge, nil); return }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        finish(.failure(.invalid)); completionHandler(nil)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        guard let http = response as? HTTPURLResponse, http.expectedContentLength <= 100 * 1024,
            [200, 201, 204].contains(http.statusCode) else {
            finish(.failure(.invalid)); completionHandler(.cancel); return
        }
        state.withLock { $0.status = http.statusCode }
        completionHandler(.allow)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let overflow = state.withLock { state in
            guard state.result == nil else { return false }
            guard state.body.count + data.count <= 100 * 1024 else { return true }
            state.body.append(data)
            return false
        }
        if overflow { finish(.failure(.invalid)); dataTask.cancel() }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        let result: Result<CarrierReply, CarrierFailure> = state.withLock { state in
            guard error == nil, let status = state.status else { return .failure(.transport) }
            return .success(CarrierReply(status: status, body: state.body))
        }
        finish(result)
    }
}
