import AsyncNetworkService
import CommonCrypto
import Crypto
import Foundation
import os
import SRP
import XCTest
@testable import XcodesLoginKit

final class SRPLoginTests: XCTestCase {
    private static let transientRefusalBody = Data(
        """
        {
          "iteration" : 0,
          "serviceErrors" : [ {
            "code" : "-900007",
            "suppressDismissal" : false
          } ]
        }
        """.utf8
    )

    private static let apple503HTML = Data(
        """
        <html>
        <head><title>503 Service Temporarily Unavailable</title></head>
        <body>
        <center><h1>503 Service Temporarily Unavailable</h1></center>
        <hr><center>Apple</center>
        </body>
        </html>
        """.utf8
    )

    // MARK: - ServiceError Decoding

    func testServiceErrorDecodesMissingWhitespaceAndNumericCodeVariants() throws {
        let missingMessage = try JSONDecoder().decode(
            ServiceError.self,
            from: Data(#"{"code":"-900007","suppressDismissal":false}"#.utf8)
        )
        XCTAssertEqual(missingMessage, ServiceError(code: "-900007", message: nil, suppressDismissal: false))
        XCTAssertEqual(missingMessage.description, "-900007")

        let blankMessage = try JSONDecoder().decode(
            ServiceError.self,
            from: Data(#"{"code":"-900007","message":"   \n  "}"#.utf8)
        )
        XCTAssertEqual(blankMessage.description, "-900007")

        let withMessage = try JSONDecoder().decode(
            ServiceError.self,
            from: Data(#"{"code":"-20209","message":"Account locked"}"#.utf8)
        )
        XCTAssertEqual(withMessage.description, "-20209: Account locked")

        let numericCode = try JSONDecoder().decode(
            ServiceError.self,
            from: Data(#"{"code":-900007,"message":"Temporarily refused"}"#.utf8)
        )
        XCTAssertEqual(numericCode.code, "-900007")
        XCTAssertEqual(numericCode.description, "-900007: Temporarily refused")
    }

    func testSignInTemporarilyUnavailableErrorDescriptions() {
        let withCodeOnly = AuthenticationError.signInTemporarilyUnavailable(
            statusCode: 400,
            code: "-900007",
            message: nil
        )
        XCTAssertEqual(
            withCodeOnly.errorDescription,
            "Apple temporarily refused the sign-in request (HTTP 400, code -900007). Wait a moment and try again, or sign in at https://account.apple.com to verify your account status."
        )

        let with503Only = AuthenticationError.signInTemporarilyUnavailable(
            statusCode: 503,
            code: nil,
            message: nil
        )
        XCTAssertEqual(
            with503Only.errorDescription,
            "Apple temporarily refused the sign-in request (HTTP 503). Wait a moment and try again, or sign in at https://account.apple.com to verify your account status."
        )

        let withCodeAndMessage = AuthenticationError.signInTemporarilyUnavailable(
            statusCode: 400,
            code: "-900007",
            message: "Try again later"
        )
        XCTAssertEqual(
            withCodeAndMessage.errorDescription,
            "Apple temporarily refused the sign-in request (HTTP 400, code -900007, Try again later). Wait a moment and try again, or sign in at https://account.apple.com to verify your account status."
        )
    }

    // MARK: - Full Cryptographic SRP-6a Handshake

    func testSRPLoginSucceedsEndToEndWithRealCryptoS2K() async throws {
        try await assertEndToEndSRPLogin(srpProtocol: .s2k, transientFailuresBeforeSuccess: 0)
    }

    func testSRPLoginSucceedsEndToEndWithLegacyS2KFO() async throws {
        try await assertEndToEndSRPLogin(srpProtocol: .s2k_fo, transientFailuresBeforeSuccess: 0)
    }

    func testSRPInitRetriesOnceOnHTTP400Minus900007AndCompletesWithFreshKeys() async throws {
        try await assertEndToEndSRPLogin(
            srpProtocol: .s2k,
            transientFailuresBeforeSuccess: 1,
            transientFailureStatusCode: 400
        )
    }

    func testSRPInitRetriesOnceOnHTTP200Minus900007AndCompletesWithFreshKeys() async throws {
        try await assertEndToEndSRPLogin(
            srpProtocol: .s2k,
            transientFailuresBeforeSuccess: 1,
            transientFailureStatusCode: 200
        )
    }

    private func assertEndToEndSRPLogin(
        srpProtocol: SRPProtocol,
        transientFailuresBeforeSuccess: Int,
        transientFailureStatusCode: Int = 400
    ) async throws {
        let username = "dev@example.com"
        let password = "correct-horse-battery-staple"
        let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: srpProtocol)
        let tracker = RequestTracker()

        let client = Self.makeClient { request in
            tracker.record(request)
            guard let url = request.url else {
                return Self.httpResponse(url: .srpInit, statusCode: 500)
            }

            switch url.path {
            case URL.federate.path:
                return Self.jsonResponse(url: url, statusCode: 200, body: Data(#"{"federated":false,"showFederatedIdpConfirmation":false}"#.utf8))

            case URL.srpInit.path:
                let payload = try Self.decodeBody(SRPInitBody.self, from: request)
                XCTAssertEqual(payload.accountName, username)
                XCTAssertEqual(payload.protocols, [.s2k, .s2k_fo])
                XCTAssertEqual(request.value(forHTTPHeaderField: "X-Apple-Widget-Key"), "test-widget-key")

                let initAttempt = tracker.recordSRPInitClientPublicKey(payload.a)
                if initAttempt <= transientFailuresBeforeSuccess {
                    return Self.jsonResponse(url: url, statusCode: transientFailureStatusCode, body: Self.transientRefusalBody)
                }

                let initResponseData = try srpServer.handleInit(clientPublicKeyBase64: payload.a)
                return Self.jsonResponse(url: url, statusCode: 200, body: initResponseData)

            case URL.signIn.path:
                return Self.httpResponse(
                    url: url,
                    statusCode: 200,
                    headers: [
                        "x-apple-hc-bits": "4",
                        "x-apple-hc-challenge": "feedfacecafebeef"
                    ]
                )

            case URL.srpComplete.path:
                let hashcash = try XCTUnwrap(request.value(forHTTPHeaderField: "X-Apple-HC"))
                XCTAssertTrue(hashcash.hasPrefix("1:4:"), "Expected minted 4-bit hashcash, got \(hashcash)")
                XCTAssertGreaterThanOrEqual(hashcash.sha1 ?? 0, 4)

                let payload = try Self.decodeBody(SRPCompleteBody.self, from: request)
                XCTAssertEqual(payload.accountName, username)
                XCTAssertFalse(payload.rememberMe)
                try srpServer.verifyComplete(c: payload.c, m1Base64: payload.m1, m2Base64: payload.m2)
                return Self.jsonResponse(url: url, statusCode: 200, body: Data(#"{"authType":"hsa2"}"#.utf8))

            case URL.olympusSession.path:
                return Self.jsonResponse(url: url, statusCode: 200, body: Data(#"{"user":{"fullName":"Test Developer"}}"#.utf8))

            default:
                XCTFail("Unexpected request URL: \(url)")
                return Self.httpResponse(url: url, statusCode: 500)
            }
        }

        let state = try await client.authenticationState(accountName: username, password: password)

        guard case .authenticated(let session) = state else {
            return XCTFail("Expected .authenticated, got \(state)")
        }
        XCTAssertEqual(session.user.fullName, "Test Developer")

        let expectedInitPaths = Array(repeating: "POST \(URL.srpInit.path)", count: transientFailuresBeforeSuccess + 1)
        XCTAssertEqual(
            tracker.requestOrder,
            ["POST \(URL.federate.path)"]
                + expectedInitPaths
                + [
                    "GET \(URL.signIn.path)",
                    "POST \(URL.srpComplete.path)",
                    "GET \(URL.olympusSession.path)"
                ]
        )

        if transientFailuresBeforeSuccess > 0 {
            let keys = tracker.srpInitPublicKeys
            XCTAssertEqual(keys.count, transientFailuresBeforeSuccess + 1)
            XCTAssertEqual(Set(keys).count, keys.count, "Each SRP init retry must generate a fresh client public key")
        }
    }

    // MARK: - SRP Init Error & Retry Handling

    func testSRPInitPersistentMinus900007StopsAfterSingleRetryAndSkipsHashcash() async throws {
        let tracker = RequestTracker()
        let client = Self.makeClient { request in
            tracker.record(request)
            guard let url = request.url, url.path == URL.srpInit.path else {
                XCTFail("Unexpected request: \(String(describing: request.url))")
                return Self.httpResponse(url: request.url ?? .srpInit, statusCode: 500)
            }
            return Self.jsonResponse(url: url, statusCode: 400, body: Self.transientRefusalBody)
        }

        do {
            _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected signInTemporarilyUnavailable")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 400, code: "-900007", message: nil))
            XCTAssertTrue(error.localizedDescription.contains("HTTP 400"))
            XCTAssertTrue(error.localizedDescription.contains("-900007"))
        }

        XCTAssertEqual(tracker.requestOrder, [
            "POST \(URL.srpInit.path)",
            "POST \(URL.srpInit.path)"
        ])
    }

    func testSRPInitTransientServerUnavailableStatusCodesDoNotRetry() async throws {
        for statusCode in [429, 502, 503, 504] {
            let tracker = RequestTracker()
            let client = Self.makeClient { request in
                tracker.record(request)
                return Self.httpResponse(
                    url: request.url ?? .srpInit,
                    statusCode: statusCode,
                    headers: ["Content-Type": "text/html"],
                    body: Self.apple503HTML
                )
            }

            do {
                _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
                XCTFail("Expected signInTemporarilyUnavailable for HTTP \(statusCode)")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: statusCode, code: nil, message: nil))
            }

            XCTAssertEqual(
                tracker.requestOrder,
                ["POST \(URL.srpInit.path)"],
                "HTTP \(statusCode) must not retry immediately or request hashcash"
            )
        }
    }

    func testSRPInitMinus900007FollowedBy503Reports503Unavailable() async throws {
        let tracker = RequestTracker()
        let client = Self.makeClient { request in
            tracker.record(request)
            let count = tracker.requestOrder.count
            if count == 1 {
                return Self.jsonResponse(url: request.url ?? .srpInit, statusCode: 400, body: Self.transientRefusalBody)
            }
            return Self.httpResponse(
                url: request.url ?? .srpInit,
                statusCode: 503,
                headers: ["Content-Type": "text/html"],
                body: Self.apple503HTML
            )
        }

        do {
            _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected signInTemporarilyUnavailable")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 503, code: nil, message: nil))
        }

        XCTAssertEqual(tracker.requestOrder, [
            "POST \(URL.srpInit.path)",
            "POST \(URL.srpInit.path)"
        ])
    }

    func testSRPInitNonTransient400ServiceErrorDoesNotRetry() async throws {
        let tracker = RequestTracker()
        let client = Self.makeClient { request in
            tracker.record(request)
            return Self.jsonResponse(
                url: request.url ?? .srpInit,
                statusCode: 400,
                body: Data(#"{"serviceErrors":[{"code":"-20101","message":"Account check failed"}]}"#.utf8)
            )
        }

        do {
            _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected unexpectedSignInResponse")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .unexpectedSignInResponse(statusCode: 400, message: "-20101: Account check failed"))
        }

        XCTAssertEqual(tracker.requestOrder, ["POST \(URL.srpInit.path)"])
    }

    func testSRPInitHTTP403AccountLockedMapsToAccountLocked() async throws {
        let tracker = RequestTracker()
        let client = Self.makeClient { request in
            tracker.record(request)
            return Self.jsonResponse(
                url: request.url ?? .srpInit,
                statusCode: 403,
                body: Data(#"{"serviceErrors":[{"code":"-20209","message":"This Apple Account has been locked."}]}"#.utf8)
            )
        }

        do {
            _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected accountLocked")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .accountLocked("This Apple Account has been locked."))
        }

        XCTAssertEqual(tracker.requestOrder, ["POST \(URL.srpInit.path)"])
    }

    func testSRPInitRejectsZeroIterationsAndEmptySaltOrServerPublicKeySafely() async throws {
        let zeroIterationClient = Self.makeClient { request in
            Self.jsonResponse(
                url: request.url ?? .srpInit,
                statusCode: 200,
                body: Data(#"{"iteration":0,"salt":"AQID","protocol":"s2k","b":"AQID","c":"c-token"}"#.utf8)
            )
        }
        do {
            _ = try await zeroIterationClient.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected invalid iteration count to throw")
        } catch AuthenticationError.unexpectedSignInResponse(let statusCode, let message) {
            XCTAssertEqual(statusCode, 200)
            XCTAssertEqual(message, "Invalid SRP iteration count (0).")
        }

        let emptySaltClient = Self.makeClient { request in
            Self.jsonResponse(
                url: request.url ?? .srpInit,
                statusCode: 200,
                body: Data(#"{"iteration":20000,"salt":"","protocol":"s2k","b":"AQID","c":"c-token"}"#.utf8)
            )
        }
        do {
            _ = try await emptySaltClient.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected srpInvalidPublicKey for empty salt")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .srpInvalidPublicKey)
        }

        let emptyServerKeyClient = Self.makeClient { request in
            Self.jsonResponse(
                url: request.url ?? .srpInit,
                statusCode: 200,
                body: Data(#"{"iteration":20000,"salt":"AQID","protocol":"s2k","b":"","c":"c-token"}"#.utf8)
            )
        }
        do {
            _ = try await emptyServerKeyClient.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected srpInvalidPublicKey for empty server public key")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .srpInvalidPublicKey)
        }
    }

    func testSRPInitRetrySleepsAndRespectsTaskCancellationDuringBackoff() async throws {
        // First verify a non-zero backoff completes cleanly and retries.
        let srpServer = MockAppleSRPServer(username: "dev@example.com", password: "secret", srpProtocol: .s2k)
        let retryTracker = RequestTracker()
        let sleepClient = Self.makeClient(srpInitRetryDelay: .milliseconds(10)) { request in
            retryTracker.record(request)
            if request.url?.path == URL.srpInit.path, retryTracker.requestOrder.count == 1 {
                return Self.jsonResponse(url: request.url ?? .srpInit, statusCode: 400, body: Self.transientRefusalBody)
            }
            if request.url?.path == URL.olympusSession.path {
                return Self.jsonResponse(url: request.url ?? .olympusSession, statusCode: 200, body: Data(#"{"user":{"fullName":"Slept OK"}}"#.utf8))
            }
            return try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                Self.jsonResponse(url: url, statusCode: 200, body: Data(#"{}"#.utf8))
            }
        }
        let state = try await sleepClient.srpLogin(accountName: "dev@example.com", password: "secret")
        guard case .authenticated(let session) = state else {
            return XCTFail("Expected .authenticated after backoff retry, got \(state)")
        }
        XCTAssertEqual(session.user.fullName, "Slept OK")

        // Next verify cancelling mid-sleep interrupts Task.sleep immediately without a second attempt.
        let tracker = RequestTracker()
        let firstAttemptCompleted = AsyncStream<Void>.makeStream()
        let client = Self.makeClient(srpInitRetryDelay: .seconds(10)) { request in
            tracker.record(request)
            firstAttemptCompleted.continuation.yield()
            return Self.jsonResponse(url: request.url ?? .srpInit, statusCode: 400, body: Self.transientRefusalBody)
        }

        let task = Task {
            try await client.srpLogin(accountName: "dev@example.com", password: "secret")
        }

        var iterator = firstAttemptCompleted.stream.makeAsyncIterator()
        _ = await iterator.next()
        try await Task.sleep(for: .milliseconds(25))
        task.cancel()

        do {
            _ = try await task.value
            XCTFail("Expected CancellationError")
        } catch is CancellationError {
            XCTAssertEqual(tracker.requestOrder, ["POST \(URL.srpInit.path)"])
        }
        firstAttemptCompleted.continuation.finish()
    }

    func testSRPInitCorrupt200JSONThrowsDecodingErrorAndPreservesErrorMessageOnUnavailable() async throws {
        let corruptClient = Self.makeClient { request in
            Self.jsonResponse(url: request.url ?? .srpInit, statusCode: 200, body: Data("not-json".utf8))
        }
        do {
            _ = try await corruptClient.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected NetworkError.decoding")
        } catch NetworkError.decoding {
            // Expected
        }

        let messageClient = Self.makeClient(maxSRPInitAttempts: 1) { request in
            Self.jsonResponse(
                url: request.url ?? .srpInit,
                statusCode: 400,
                body: Data(#"{"iteration":0,"serviceErrors":[{"code":"-900007","message":"Rate limited by Apple"}]}"#.utf8)
            )
        }
        do {
            _ = try await messageClient.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected signInTemporarilyUnavailable")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 400, code: "-900007", message: "Rate limited by Apple"))
        }
    }

    func testSRPInitTransportErrorPropagatesWithoutRetry() async throws {
        let tracker = RequestTracker()
        let client = Self.makeClient { request in
            tracker.record(request)
            throw URLError(.notConnectedToInternet)
        }

        do {
            _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected transport error to propagate")
        } catch is AuthenticationError {
            XCTFail("Transport errors must not be converted into AuthenticationError")
        } catch is CancellationError {
            XCTFail("Transport errors must not be converted into CancellationError")
        } catch {
            // AsyncHTTPNetworkService maps nil-response transport failures to NetworkError.noDataInResponse.
        }

        XCTAssertEqual(tracker.requestOrder, ["POST \(URL.srpInit.path)"])
    }

    // MARK: - SRP Complete & Hashcash Edge Cases

    func testSRPCompleteHTTP503HTMLReportsTemporarilyUnavailableInsteadOfDecodingError() async throws {
        let srpServer = MockAppleSRPServer(username: "dev@example.com", password: "secret", srpProtocol: .s2k)
        let client = Self.makeClient { request in
            try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                Self.httpResponse(
                    url: url,
                    statusCode: 503,
                    headers: ["Content-Type": "text/html"],
                    body: Self.apple503HTML
                )
            }
        }

        do {
            _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected signInTemporarilyUnavailable")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 503, code: nil, message: nil))
        }
    }

    func testSRPCompleteStatusCodesAndCaseInsensitiveTwoFactorHeaders() async throws {
        let username = "dev@example.com"
        let password = "secret"

        // 401 -> invalidUsernameOrPassword even with empty body
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.httpResponse(url: url, statusCode: 401)
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected invalidUsernameOrPassword")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .invalidUsernameOrPassword(username: username))
            }
        }

        // 403 JSON -20209 -> accountLocked
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.jsonResponse(
                        url: url,
                        statusCode: 403,
                        body: Data(#"{"serviceErrors":[{"code":"-20209","message":"Locked for security."}]}"#.utf8)
                    )
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected accountLocked")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .accountLocked("Locked for security."))
            }
        }

        // 403 non-JSON -> unexpectedSignInResponse (not empty accountLocked)
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.httpResponse(
                        url: url,
                        statusCode: 403,
                        headers: ["Content-Type": "text/plain"],
                        body: Data("Forbidden by edge".utf8)
                    )
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected unexpectedSignInResponse")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .unexpectedSignInResponse(statusCode: 403, message: "Forbidden by edge"))
            }
        }

        // 412 with hsa2 -> appleIDAndPrivacyAcknowledgementRequired
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.jsonResponse(url: url, statusCode: 412, body: Data(#"{"authType":"hsa2"}"#.utf8))
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected appleIDAndPrivacyAcknowledgementRequired")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .appleIDAndPrivacyAcknowledgementRequired)
            }
        }

        // 409 with lowercase HTTP/2 session headers -> waitingForSecondFactor
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                if request.url?.path == URL.authOptions.path {
                    XCTAssertEqual(request.value(forHTTPHeaderField: "X-Apple-ID-Session-Id"), "session-123")
                    XCTAssertEqual(request.value(forHTTPHeaderField: "scnt"), "scnt-456")
                    return Self.jsonResponse(
                        url: request.url ?? .authOptions,
                        statusCode: 200,
                        body: Data(#"{"trustedPhoneNumbers":[{"id":1,"numberWithDialCode":"+1 (•••) •••-••00"}],"noTrustedDevices":false}"#.utf8)
                    )
                }
                return try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.jsonResponse(
                        url: url,
                        statusCode: 409,
                        headers: [
                            "x-apple-id-session-id": "session-123",
                            "scnt": "scnt-456"
                        ],
                        body: Data(#"{"authType":"hsa2"}"#.utf8)
                    )
                }
            }
            let state = try await client.srpLogin(accountName: username, password: password)
            guard case .waitingForSecondFactor(.codeSent, _, let sessionData) = state else {
                return XCTFail("Expected .waitingForSecondFactor(.codeSent), got \(state)")
            }
            XCTAssertEqual(sessionData.sessionID, "session-123")
            XCTAssertEqual(sessionData.scnt, "scnt-456")
        }

        // 409 missing headers -> unexpectedSignInResponse (no force-unwrap crash)
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.jsonResponse(url: url, statusCode: 409, body: Data(#"{"authType":"hsa2"}"#.utf8))
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected unexpectedSignInResponse")
            } catch AuthenticationError.unexpectedSignInResponse(let statusCode, let message) {
                XCTAssertEqual(statusCode, 409)
                XCTAssertNotNil(message)
            }
        }

        // 200 with empty body -> validates session cleanly
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                if request.url?.path == URL.olympusSession.path {
                    return Self.jsonResponse(url: request.url ?? .olympusSession, statusCode: 200, body: Data(#"{"user":{"fullName":"Empty Body OK"}}"#.utf8))
                }
                return try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.httpResponse(url: url, statusCode: 200)
                }
            }
            let state = try await client.srpLogin(accountName: username, password: password)
            guard case .authenticated(let session) = state else {
                return XCTFail("Expected authenticated state, got \(state)")
            }
            XCTAssertEqual(session.user.fullName, "Empty Body OK")
        }

        // 400 -900007 on complete -> signInTemporarilyUnavailable
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.jsonResponse(url: url, statusCode: 400, body: Self.transientRefusalBody)
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected signInTemporarilyUnavailable")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 400, code: "-900007", message: nil))
            }
        }

        // 200 with -900007 serviceErrors on complete -> signInTemporarilyUnavailable
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.jsonResponse(url: url, statusCode: 200, body: Self.transientRefusalBody)
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected signInTemporarilyUnavailable")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 200, code: "-900007", message: nil))
            }
        }

        // 200 with other serviceErrors on complete -> unexpectedSignInResponse
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.jsonResponse(
                        url: url,
                        statusCode: 200,
                        body: Data(#"{"serviceErrors":[{"code":"-22406","message":"Verification required"}]}"#.utf8)
                    )
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected unexpectedSignInResponse")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .unexpectedSignInResponse(statusCode: 200, message: "-22406: Verification required"))
            }
        }

        // 500 with empty body on complete -> unexpectedSignInResponse(500, nil)
        do {
            let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: .s2k)
            let client = Self.makeClient { request in
                try Self.handleUpToComplete(request: request, srpServer: srpServer) { url in
                    Self.httpResponse(url: url, statusCode: 500)
                }
            }
            do {
                _ = try await client.srpLogin(accountName: username, password: password)
                XCTFail("Expected unexpectedSignInResponse")
            } catch let error as AuthenticationError {
                XCTAssertEqual(error, .unexpectedSignInResponse(statusCode: 500, message: nil))
            }
        }
    }

    func testLoadHashcashMaps503ToSignInTemporarilyUnavailable() async throws {
        let srpServer = MockAppleSRPServer(username: "dev@example.com", password: "secret", srpProtocol: .s2k)
        let client = Self.makeClient { request in
            guard let url = request.url else {
                return Self.httpResponse(url: .signIn, statusCode: 500)
            }
            if url.path == URL.srpInit.path {
                let payload = try Self.decodeBody(SRPInitBody.self, from: request)
                return Self.jsonResponse(url: url, statusCode: 200, body: try srpServer.handleInit(clientPublicKeyBase64: payload.a))
            }
            if url.path == URL.signIn.path {
                return Self.httpResponse(url: url, statusCode: 503, headers: ["Content-Type": "text/html"], body: Self.apple503HTML)
            }
            XCTFail("Unexpected request: \(url)")
            return Self.httpResponse(url: url, statusCode: 500)
        }

        do {
            _ = try await client.srpLogin(accountName: "dev@example.com", password: "secret")
            XCTFail("Expected signInTemporarilyUnavailable")
        } catch let error as AuthenticationError {
            XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 503, code: nil, message: nil))
        }
    }

    func testConcurrentSRPLoginsUnderMixedResponsesAreThreadSafe() async throws {
        try await withThrowingTaskGroup(of: Void.self) { group in
            for index in 0..<12 {
                group.addTask {
                    let username = "dev-\(index)@example.com"
                    let password = "password-\(index)"
                    let srpProtocol: SRPProtocol = index.isMultiple(of: 2) ? .s2k : .s2k_fo
                    let srpServer = MockAppleSRPServer(username: username, password: password, srpProtocol: srpProtocol, iterations: 200)
                    let tracker = RequestTracker()

                    let client = Self.makeClient { request in
                        tracker.record(request)
                        guard let url = request.url else {
                            return Self.httpResponse(url: .srpInit, statusCode: 500)
                        }
                        if index % 3 == 2 {
                            return Self.httpResponse(url: url, statusCode: 503, headers: ["Content-Type": "text/html"], body: Self.apple503HTML)
                        }
                        if url.path == URL.srpInit.path, index % 3 == 1, tracker.requestOrder.count == 1 {
                            return Self.jsonResponse(url: url, statusCode: 400, body: Self.transientRefusalBody)
                        }
                        if url.path == URL.olympusSession.path {
                            return Self.jsonResponse(url: url, statusCode: 200, body: Data(#"{"user":{"fullName":"User \#(index)"}}"#.utf8))
                        }
                        return try Self.handleUpToComplete(request: request, srpServer: srpServer) { completeURL in
                            Self.jsonResponse(url: completeURL, statusCode: 200, body: Data(#"{}"#.utf8))
                        }
                    }

                    if index % 3 == 2 {
                        do {
                            _ = try await client.srpLogin(accountName: username, password: password)
                            XCTFail("Expected 503 for worker \(index)")
                        } catch let error as AuthenticationError {
                            XCTAssertEqual(error, .signInTemporarilyUnavailable(statusCode: 503, code: nil, message: nil))
                        }
                    } else {
                        let state = try await client.srpLogin(accountName: username, password: password)
                        guard case .authenticated(let session) = state else {
                            return XCTFail("Expected authenticated state for worker \(index), got \(state)")
                        }
                        XCTAssertEqual(session.user.fullName, "User \(index)")
                    }
                }
            }
            try await group.waitForAll()
        }
    }

    // MARK: - Live Apple Smoke Test (Opt-in)

    func testLiveAppleSRPInitNeverLeaksRawNon200StatusCode() async throws {
        guard ProcessInfo.processInfo.environment["XCODES_LOGIN_KIT_LIVE_SRP_TEST"] == "1" else {
            throw XCTSkip("Set XCODES_LOGIN_KIT_LIVE_SRP_TEST=1 to contact idmsa.apple.com")
        }

        let configuration = URLSessionConfiguration.ephemeral
        let session = URLSession(configuration: configuration)
        let client = Client(urlSession: session)

        do {
            _ = try await client.srpLogin(
                accountName: "xcodes-login-kit-live-probe-nonexistent@example.com",
                password: "not-a-real-password-12345"
            )
            XCTFail("Expected nonexistent account login to fail")
        } catch let error as AuthenticationError {
            switch error {
            case .invalidUsernameOrPassword, .signInTemporarilyUnavailable:
                break
            default:
                XCTFail("Unexpected AuthenticationError from live Apple endpoint: \(error)")
            }
        } catch {
            XCTFail("Expected typed AuthenticationError (not raw NetworkError), got: \(error)")
        }
    }

    // MARK: - Helpers

    private static func makeClient(
        srpInitRetryDelay: Duration = .zero,
        maxSRPInitAttempts: Int = 2,
        handler: @escaping SRPStubURLProtocol.Handler
    ) -> Client {
        let session = SRPStubURLProtocol.session(handler: handler)
        let resolver = AppleServiceKeyResolver(
            provider: .fixed("test-widget-key"),
            cache: .disabled,
            loadSignOutResponse: {
                (Data(), HTTPURLResponse(url: .appStoreConnectLogout, statusCode: 500, httpVersion: nil, headerFields: nil)!)
            },
            loadOlympusResponse: {
                (Data(), HTTPURLResponse(url: URLRequest.olympusServiceKeyFallback.url!, statusCode: 500, httpVersion: nil, headerFields: nil)!)
            }
        )
        return Client(
            urlSession: session,
            serviceKeyResolver: resolver,
            srpInitRetryDelay: srpInitRetryDelay,
            maxSRPInitAttempts: maxSRPInitAttempts
        )
    }

    private static func handleUpToComplete(
        request: URLRequest,
        srpServer: MockAppleSRPServer,
        completeHandler: (URL) -> (Data, HTTPURLResponse)
    ) throws -> (Data, HTTPURLResponse) {
        guard let url = request.url else {
            return httpResponse(url: .srpInit, statusCode: 500)
        }
        switch url.path {
        case URL.srpInit.path:
            let payload = try decodeBody(SRPInitBody.self, from: request)
            return jsonResponse(url: url, statusCode: 200, body: try srpServer.handleInit(clientPublicKeyBase64: payload.a))
        case URL.signIn.path:
            return httpResponse(
                url: url,
                statusCode: 200,
                headers: [
                    "X-Apple-HC-Bits": "4",
                    "X-Apple-HC-Challenge": "deadbeef12345678"
                ]
            )
        case URL.srpComplete.path:
            return completeHandler(url)
        default:
            XCTFail("Unexpected request URL: \(url)")
            return httpResponse(url: url, statusCode: 500)
        }
    }

    private static func jsonResponse(
        url: URL,
        statusCode: Int,
        headers: [String: String] = [:],
        body: Data
    ) -> (Data, HTTPURLResponse) {
        var allHeaders = ["Content-Type": "application/json"]
        for (key, value) in headers {
            allHeaders[key] = value
        }
        return httpResponse(url: url, statusCode: statusCode, headers: allHeaders, body: body)
    }

    private static func httpResponse(
        url: URL,
        statusCode: Int,
        headers: [String: String] = [:],
        body: Data = Data()
    ) -> (Data, HTTPURLResponse) {
        (
            body,
            HTTPURLResponse(
                url: url,
                statusCode: statusCode,
                httpVersion: nil,
                headerFields: headers
            )!
        )
    }

    private static func decodeBody<T: Decodable>(_ type: T.Type, from request: URLRequest) throws -> T {
        let data = try XCTUnwrap(readBody(from: request), "Expected HTTP body on \(String(describing: request.url))")
        return try JSONDecoder().decode(type, from: data)
    }

    private static func readBody(from request: URLRequest) -> Data? {
        if let body = request.httpBody {
            return body
        }
        guard let stream = request.httpBodyStream else {
            return nil
        }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count > 0 {
                data.append(buffer, count: count)
            } else {
                break
            }
        }
        return data
    }
}

private struct SRPInitBody: Decodable {
    let a: String
    let accountName: String
    let protocols: [SRPProtocol]
}

private struct SRPCompleteBody: Decodable {
    let accountName: String
    let c: String
    let m1: String
    let m2: String
    let rememberMe: Bool
}

/// Real RFC 5054 2048-bit SRP-6a server verifier matching Apple's s2k / s2k_fo derivation.
private final class MockAppleSRPServer: Sendable {
    private struct State: Sendable {
        var latestClientPublicKeyBytes: [UInt8]?
        var latestServerPublicKeyBytes: [UInt8]?
        var latestServerPrivateKeyBytes: [UInt8]?
        var latestCookie: String?
    }

    private let username: String
    private let salt: [UInt8]
    private let iterations: Int
    private let srpProtocol: SRPProtocol
    private let verifierBytes: [UInt8]
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(username: String, password: String, srpProtocol: SRPProtocol, iterations: Int = 1000) {
        self.username = username
        self.salt = Array("0123456789abcdef".utf8)
        self.iterations = iterations
        self.srpProtocol = srpProtocol

        let derived = Self.applePBKDF2(password: password, salt: salt, iterations: iterations, srpProtocol: srpProtocol)
        let client = SRPClient(configuration: SRPConfiguration<SHA256>(.N2048))
        let message = [UInt8](Data([0x3a]) + derived)
        self.verifierBytes = SRPKey(client.generatePasswordVerifier(message: message, salt: salt)).bytes
    }

    func handleInit(clientPublicKeyBase64: String) throws -> Data {
        let clientPubData = try XCTUnwrap(Data(base64Encoded: clientPublicKeyBase64))
        let clientPublicKeyBytes = [UInt8](clientPubData)
        let server = SRPServer(configuration: SRPConfiguration<SHA256>(.N2048))
        let serverKeys = server.generateKeys(verifier: SRPKey(verifierBytes))
        let serverPublicKeyBytes = serverKeys.public.bytes
        let serverPrivateKeyBytes = serverKeys.private.bytes
        let cookie = "c-\(UUID().uuidString)"

        state.withLock {
            $0.latestClientPublicKeyBytes = clientPublicKeyBytes
            $0.latestServerPublicKeyBytes = serverPublicKeyBytes
            $0.latestServerPrivateKeyBytes = serverPrivateKeyBytes
            $0.latestCookie = cookie
        }

        let response: [String: Any] = [
            "iteration": iterations,
            "salt": Data(salt).base64EncodedString(),
            "protocol": srpProtocol.rawValue,
            "b": Data(serverPublicKeyBytes).base64EncodedString(),
            "c": cookie
        ]
        return try JSONSerialization.data(withJSONObject: response)
    }

    func verifyComplete(c: String, m1Base64: String, m2Base64: String) throws {
        let snapshot = state.withLock { $0 }
        let clientPublicKey = SRPKey(try XCTUnwrap(snapshot.latestClientPublicKeyBytes))
        let serverKeys = SRPKeyPair(
            public: SRPKey(try XCTUnwrap(snapshot.latestServerPublicKeyBytes)),
            private: SRPKey(try XCTUnwrap(snapshot.latestServerPrivateKeyBytes))
        )
        let expectedCookie = try XCTUnwrap(snapshot.latestCookie)
        XCTAssertEqual(c, expectedCookie)

        let m1 = [UInt8](try XCTUnwrap(Data(base64Encoded: m1Base64)))
        let m2 = [UInt8](try XCTUnwrap(Data(base64Encoded: m2Base64)))

        let server = SRPServer(configuration: SRPConfiguration<SHA256>(.N2048))
        let sharedSecret = try server.calculateSharedSecret(
            clientPublicKey: clientPublicKey,
            serverKeys: serverKeys,
            verifier: SRPKey(verifierBytes)
        )
        let expectedM2 = try server.verifyClientProof(
            proof: m1,
            username: username,
            salt: salt,
            clientPublicKey: clientPublicKey,
            serverPublicKey: serverKeys.public,
            sharedSecret: sharedSecret
        )
        XCTAssertEqual(m2, expectedM2, "Client M2 proof must match server verification proof")
    }

    private static func applePBKDF2(password: String, salt: [UInt8], iterations: Int, srpProtocol: SRPProtocol) -> Data {
        let digest = Data(SHA256.hash(data: Data(password.utf8)))
        let input: Data
        switch srpProtocol {
        case .s2k:
            input = digest
        case .s2k_fo:
            input = Data(digest.map { String(format: "%02hhx", $0) }.joined().utf8)
        }
        var derived = Data(repeating: 0, count: 32)
        let status = derived.withUnsafeMutableBytes { outBytes in
            salt.withUnsafeBytes { saltBytes in
                input.withUnsafeBytes { passBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passBytes.baseAddress!.assumingMemoryBound(to: UInt8.self),
                        input.count,
                        saltBytes.baseAddress!.assumingMemoryBound(to: UInt8.self),
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        outBytes.baseAddress!.assumingMemoryBound(to: UInt8.self),
                        32
                    )
                }
            }
        }
        precondition(status == kCCSuccess)
        return derived
    }
}

private final class RequestTracker: Sendable {
    private struct State: Sendable {
        var requestOrder: [String] = []
        var srpInitPublicKeys: [String] = []
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    var requestOrder: [String] {
        state.withLock { $0.requestOrder }
    }

    var srpInitPublicKeys: [String] {
        state.withLock { $0.srpInitPublicKeys }
    }

    func record(_ request: URLRequest) {
        let method = request.httpMethod ?? "GET"
        let path = request.url?.path ?? "<nil>"
        state.withLock {
            $0.requestOrder.append("\(method) \(path)")
        }
    }

    @discardableResult
    func recordSRPInitClientPublicKey(_ key: String) -> Int {
        state.withLock {
            $0.srpInitPublicKeys.append(key)
            return $0.srpInitPublicKeys.count
        }
    }
}

private final class SRPStubURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) throws -> (Data, HTTPURLResponse)

    private static let sessionIDHeader = "X-XcodesLoginKit-Test-Session"
    private static let handlers = OSAllocatedUnfairLock<[String: Handler]>(initialState: [:])

    static func session(handler: @escaping Handler) -> URLSession {
        let sessionID = UUID().uuidString
        handlers.withLock { $0[sessionID] = handler }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpAdditionalHeaders = [sessionIDHeader: sessionID]
        configuration.protocolClasses = [SRPStubURLProtocol.self]
        return URLSession(configuration: configuration)
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.value(forHTTPHeaderField: sessionIDHeader) != nil
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let handler = request.value(forHTTPHeaderField: Self.sessionIDHeader).flatMap { sessionID in
            Self.handlers.withLock { $0[sessionID] }
        }
        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }

        do {
            let (data, response) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}
