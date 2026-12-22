import Foundation
import CoreFoundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

// Apple-device Private Access Token client.
// macOS 13+ / iOS 16+, Apple ID signed in with Automatic Verification enabled.
// URLSession performs the 401 PrivateToken challenge automatically:
// blind -> Apple attester -> issuer -> unblind -> authenticated retry.
// Apple does not expose the raw pat_b64 to apps; the OS sends it directly to
// the origin. This signer therefore performs the caller's HTTP request and
// returns the origin's response (status, headers, body, redemptionToken).
// No hardcoded Roblox URL, no solver service, no exported Apple keys.

private let defaultPort: UInt16 = 8787
private let maxRequestBytes = 64 * 1024

struct SignRequest: Codable {
    let endpoint: String?
    let body: String?
    let www_authenticate: String?
    let origin: String?
    let proxy: String?
    let cookies: [String: String]?
}

struct SignResponse: Codable {
    let status: Int?
    let body: String?
    let www_authenticate: String?
    let redemptionToken: String?
    let error: String?
    let detail: String?
    let issuer: String?
    let origin_info: String?
    let challenge_digest: String?
}

struct TokenChallenge {
    let tokenType: UInt16
    let issuerName: String
    let redemptionContext: [UInt8]
    let originInfo: String
    let raw: [UInt8]

    static func parse(_ bytes: [UInt8]) throws -> TokenChallenge {
        var i = 0
        func take(_ n: Int) throws -> [UInt8] {
            guard n >= 0, i + n <= bytes.count else { throw SignError.badChallenge }
            let slice = Array(bytes[i..<(i + n)])
            i += n
            return slice
        }
        func u16() throws -> UInt16 {
            let b = try take(2)
            return (UInt16(b[0]) << 8) | UInt16(b[1])
        }
        let type = try u16()
        let issuerLen = Int(try u16())
        let issuerBytes = try take(issuerLen)
        let ctxLen = Int(try take(1)[0])
        guard ctxLen == 0 || ctxLen == 32 else { throw SignError.badChallenge }
        let ctx = try take(ctxLen)
        let originLen = Int(try u16())
        let originBytes = try take(originLen)
        guard i == bytes.count else { throw SignError.badChallenge }
        guard let issuer = String(bytes: issuerBytes, encoding: .utf8),
              let origin = String(bytes: originBytes, encoding: .utf8) else {
            throw SignError.badChallenge
        }
        return TokenChallenge(tokenType: type, issuerName: issuer,
                              redemptionContext: ctx, originInfo: origin,
                              raw: bytes)
    }
}

enum SignError: Error {
    case badChallenge
    case badRequest
    case mismatch
    case noRedemption
}

private func b64urlDecode(_ s: String) -> [UInt8]? {
    var clean = s.replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let pad = (4 - clean.count % 4) % 4
    clean += String(repeating: "=", count: pad)
    guard let d = Data(base64Encoded: clean) else { return nil }
    return [UInt8](d)
}

private func sha256Hex(_ bytes: [UInt8]) -> String {
    Array(SHA256.hash(data: Data(bytes)))
        .map { String(format: "%02x", $0) }
        .joined()
}

private func parseAuthChallenge(_ header: String) -> TokenChallenge? {
    // WWW-Authenticate: PrivateToken challenge="...", token-key="..."
    guard header.lowercased().contains("privatetoken") else { return nil }
    for part in header.split(separator: ",") {
        let kv = part.split(separator: "=", maxSplits: 1)
        guard kv.count == 2 else { continue }
        let key = kv[0].trimmingCharacters(in: .whitespaces).lowercased()
        guard key == "challenge" else { continue }
        var value = kv[1].trimmingCharacters(in: .whitespaces)
        if value.hasPrefix("\"") && value.hasSuffix("\"") {
            value = String(value.dropFirst().dropLast())
        }
        guard let raw = b64urlDecode(value),
              let parsed = try? TokenChallenge.parse(raw),
              parsed.tokenType == 2 else { return nil }
        return parsed
    }
    return nil
}

private func proxyDictionary(_ proxy: String?) -> [AnyHashable: Any]? {
    guard let proxy = proxy, !proxy.isEmpty,
          let url = URL(string: proxy.contains("://") ? proxy : "http://" + proxy),
          let host = url.host, let port = url.port else { return nil }
    return [
        kCFStreamPropertyHTTPProxyHost: host,
        kCFStreamPropertyHTTPProxyPort: port,
        kCFStreamPropertyHTTPSProxyHost: host,
        kCFStreamPropertyHTTPSProxyPort: port
    ]
}

private func blankResponse(_ error: String, detail: String? = nil,
                           status: Int? = nil, body: String? = nil,
                           www: String? = nil, challenge: TokenChallenge? = nil) -> SignResponse {
    SignResponse(status: status, body: body, www_authenticate: www,
                 redemptionToken: nil, error: error, detail: detail,
                 issuer: challenge?.issuerName,
                 origin_info: challenge?.originInfo,
                 challenge_digest: challenge.map { sha256Hex($0.raw) })
}

@available(macOS 10.15, iOS 13.0, *)
func performAuthenticatedRequest(_ req: SignRequest, expectedOrigin: String) async -> SignResponse {
    guard let endpoint = req.endpoint, !endpoint.isEmpty,
          let url = URL(string: endpoint), url.scheme == "https",
          let host = url.host else {
        return blankResponse("bad_endpoint", detail: "https endpoint required")
    }

    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.setValue("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                     forHTTPHeaderField: "User-Agent")
    request.httpBody = (req.body ?? "{}").data(using: .utf8)

    if let cookies = req.cookies, !cookies.isEmpty {
        let header = cookies.map { "\($0.key)=\($0.value)" }.joined(separator: "; ")
        request.setValue(header, forHTTPHeaderField: "Cookie")
    }

    let config = URLSessionConfiguration.default
    config.timeoutIntervalForRequest = 45
    config.timeoutIntervalForResource = 60
    config.requestCachePolicy = .reloadIgnoringLocalCacheData
    config.httpShouldSetCookies = true
    if let pd = proxyDictionary(req.proxy) {
        config.connectionProxyDictionary = pd
    }

    // No delegate: URLSession's built-in PrivateToken handling runs automatically
    // when the process is in the foreground on an Apple-ID-signed-in Apple device.
    let session = URLSession(configuration: config)
    defer { session.invalidateAndCancel() }

    let data: Data
    let response: URLResponse
    do {
        (data, response) = try await session.data(for: request)
    } catch {
        return blankResponse("request_failed", detail: error.localizedDescription)
    }

    guard let http = response as? HTTPURLResponse else {
        return blankResponse("no_http_response")
    }
    let bodyText = String(data: data, encoding: .utf8)
    let www = http.value(forHTTPHeaderField: "WWW-Authenticate")
    let parsedChallenge = www.flatMap { parseAuthChallenge($0) }

    if let ch = parsedChallenge, !ch.originInfo.isEmpty {
        let origins = ch.originInfo.split(separator: ",").map(String.init)
        guard origins.contains(where: { $0.lowercased() == expectedOrigin.lowercased() }) else {
            return blankResponse("origin_mismatch", detail: ch.originInfo,
                                 status: http.statusCode, body: bodyText,
                                 www: www, challenge: ch)
        }
    }

    guard http.statusCode == 200 else {
        return blankResponse("http_\(http.statusCode)", detail: bodyText,
                             status: http.statusCode, body: bodyText,
                             www: www, challenge: parsedChallenge)
    }

    let redemption: String? = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])
        .flatMap { $0["redemptionToken"] as? String }
        .filter { !$0.isEmpty }

    return SignResponse(status: http.statusCode, body: bodyText,
                        www_authenticate: www, redemptionToken: redemption,
                        error: redemption == nil ? "no_redemption_token" : nil,
                        detail: redemption == nil ? bodyText : nil,
                        issuer: parsedChallenge?.issuerName,
                        origin_info: parsedChallenge?.originInfo,
                        challenge_digest: parsedChallenge.map { sha256Hex($0.raw) })
}

@available(macOS 10.15, iOS 13.0, *)
func handleRequest(_ body: Data) async -> SignResponse {
    guard let req = try? JSONDecoder().decode(SignRequest.self, from: body),
          let endpoint = req.endpoint, !endpoint.isEmpty,
          let url = URL(string: endpoint), url.scheme == "https",
          let host = url.host else {
        return blankResponse("bad_request", detail: "https endpoint required")
    }
    let expectedOrigin = req.origin?.isEmpty == false ? req.origin! : host
    if let origin = req.origin, !origin.isEmpty,
       origin.lowercased() != host.lowercased() {
        return blankResponse("unexpected_origin", detail: "\(origin) != \(host)")
    }
    if let www = req.www_authenticate, !www.isEmpty, parseAuthChallenge(www) == nil {
        return blankResponse("invalid_www_authenticate",
                             detail: "no supported PrivateToken type-2 challenge",
                             www: www)
    }

    let result = await performAuthenticatedRequest(req, expectedOrigin: expectedOrigin)
    // Fail closed: the token must answer the exact challenge the caller supplied.
    if let expected = req.www_authenticate, !expected.isEmpty,
       let got = result.www_authenticate,
       let a = parseAuthChallenge(expected), let b = parseAuthChallenge(got),
       a.raw != b.raw {
        return blankResponse("challenge_mismatch",
                             detail: "device challenge differs from supplied challenge",
                             status: result.status, body: result.body,
                             www: got, challenge: b)
    }
    return result
}

// Minimal HTTP server, POSIX sockets, no external dependencies.
private func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
    var offset = 0
    while offset < bytes.count {
        let n = bytes.withUnsafeBytes { raw in
            send(fd, raw.baseAddress!.advanced(by: offset), bytes.count - offset, 0)
        }
        if n <= 0 { return false }
        offset += n
    }
    return true
}

private func readHTTPRequest(_ fd: Int32) -> Data? {
    var header = [UInt8]()
    var buf = [UInt8](repeating: 0, count: 4096)
    let headerEnd: [UInt8] = [13, 10, 13, 10]

    while header.count < maxRequestBytes {
        let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress, buf.count, 0) }
        if n <= 0 { return nil }
        header.append(contentsOf: buf[0..<n])
        if header.count >= 4 && Array(header.suffix(4)) == headerEnd { break }
    }
    guard let head = String(bytes: header, encoding: .utf8) else { return nil }
    var contentLength = 0
    for line in head.split(separator: "\r\n") {
        let parts = line.split(separator: ":", maxSplits: 1)
        if parts.count == 2 &&
           parts[0].lowercased().trimmingCharacters(in: .whitespaces) == "content-length" {
            contentLength = Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0
        }
    }
    guard contentLength > 0, contentLength <= maxRequestBytes else { return nil }

    var body = [UInt8]()
    let headBytes = head.utf8.count
    if header.count > headBytes {
        body.append(contentsOf: header[headBytes..<header.count])
    }
    while body.count < contentLength {
        let want = min(buf.count, contentLength - body.count)
        let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress, want, 0) }
        if n <= 0 { return nil }
        body.append(contentsOf: buf[0..<n])
    }
    return Data(body)
}

func serve(port: UInt16, bindAddr: String) throws {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw NSError(domain: "socket", code: errno) }
    defer { close(fd) }
    var reuse: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = inet_addr(bindAddr)
    guard addr.sin_addr.s_addr != INADDR_NONE else {
        throw NSError(domain: "bind", code: errno)
    }
    let bindResult = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindResult == 0 else { throw NSError(domain: "bind", code: errno) }
    guard listen(fd, 16) == 0 else { throw NSError(domain: "listen", code: errno) }
    fputs("pat_signer: listening on http://\(bindAddr):\(port)/sign\n", stderr)

    while true {
        let client = accept(fd, nil, nil)
        guard client >= 0 else { continue }
        Task.detached {
            defer { close(client) }
            guard let body = readHTTPRequest(client) else { return }
            let result = await handleRequest(body)
            let payload = (try? JSONEncoder().encode(result)) ?? Data("{}".utf8)
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" +
                       "Content-Length: \(payload.count)\r\nConnection: close\r\n\r\n"
            _ = writeAll(client, Array(head.utf8))
            _ = writeAll(client, Array(payload))
        }
    }
}

@available(macOS 10.15, iOS 13.0, *)
private func runOnce() async {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    let result = await handleRequest(input)
    let payload = (try? JSONEncoder().encode(result)) ?? Data("{}".utf8)
    FileHandle.standardOutput.write(payload)
    FileHandle.standardOutput.write(Data("\n".utf8))
}

// Xcode iOS targets define PAT_SIGNER_LIBRARY so PatSignerApp.swift owns @main.
#if !PAT_SIGNER_LIBRARY
@main
struct PATSigner {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.contains("--once") {
            await runOnce()
            return
        }
        var port = defaultPort
        if let i = args.firstIndex(of: "--port"), i + 1 < args.count,
           let p = UInt16(args[i + 1]) {
            port = p
        }
        var bindAddr = "127.0.0.1"
        if let i = args.firstIndex(of: "--bind"), i + 1 < args.count {
            bindAddr = args[i + 1]
        }
        do {
            try serve(port: port, bindAddr: bindAddr)
        } catch {
            fputs("pat_signer: \(error)\n", stderr)
            exit(1)
        }
    }
}
#endif
