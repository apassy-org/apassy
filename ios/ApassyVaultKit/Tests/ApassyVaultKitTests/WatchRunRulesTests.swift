import Foundation
import Testing
@testable import ApassyVaultKit

/// The rules and the models of the run screens of the watch (ADR 0051, ios-core-v1 section 5.13),
/// without a model: the answers of the core as the contract gives them, the phases, the results,
/// and the locator of Open on iPhone. Synthetic data only.
@Suite struct WatchRunRulesTests {
    private let seconds: UInt64 = 1_790_000_000
    private var now: Date { Date(timeIntervalSince1970: TimeInterval(seconds)) }

    private func run(
        state: String = "open", policy: WatchRunPolicy? = WatchPreview.policy(), problem: String? = nil,
        receipt: WatchRunReceipt? = nil, expiresIn: UInt64 = 200
    ) -> WatchRun {
        let base = WatchPreview.run(
            policy: policy, state: state, problem: problem, created: seconds - 10, expires: seconds + expiresIn
        ).run
        return WatchRun(
            vaultID: base.vaultID, qid: base.qid, state: base.state, askerName: base.askerName,
            expiresAt: base.expiresAt, digest: base.digest, agent: base.agent, action: base.action,
            production: base.production, problem: base.problem, policy: base.policy, receipt: receipt)
    }

    // MARK: - The answers of the core

    /// The example of `watch_runs_list` in ios-core-v1 section 5.13, and a row with a problem.
    @Test func theListOfTheContractDecodes() throws {
        let json = """
            {"protocol": "apassy-watch-run", "version": 1, "runs": [
             {"vault_id": "v1", "qid": "oKGio6SlpqeoqaqrrK2urw", "state": "open", "asker_name": "MacBook Pro",
              "expires_at": 1790000300, "digest": "0807", "agent": "claude-code", "action": "change",
              "production": false, "problem": null,
              "policy": {"watch_policy": "allow_once", "policy_hash": "af45", "action_known": false,
                         "flags": ["secret_output"], "second_tap": true,
                         "warnings": ["The command could print the secret.",
                                      "Apassy can't tell what this command does."]},
              "receipt": null},
             {"vault_id": "v1", "qid": "AAECAwQFBgcICQoLDA0ODw", "state": "open", "asker_name": "MacBook Pro",
              "expires_at": 1790000300, "digest": null, "agent": null, "action": null, "production": null,
              "problem": "Connect this watch again to read this question.", "policy": null, "receipt": null}]}
            """
        let snapshot = try JSONDecoder().decode(WatchRunsSnapshot.self, from: Data(json.utf8))
        #expect(snapshot.protocolName == "apassy-watch-run" && snapshot.version == 1)
        let first = try #require(snapshot.runs.first)
        #expect(first.id == "run:v1:oKGio6SlpqeoqaqrrK2urw")
        #expect(first.agent == "claude-code" && first.action == "change" && first.production == false)
        let policy = try #require(first.policy)
        #expect(policy.allowsOnce && policy.secondTap && !policy.actionKnown)
        #expect(policy.policyHash == "af45" && policy.flags == ["secret_output"])
        #expect(policy.warnings.count == 2)
        let problem = snapshot.runs[1]
        #expect(problem.problem == "Connect this watch again to read this question.")
        #expect(problem.digest == nil && problem.policy == nil && problem.receipt == nil)
    }

    /// A policy or a receipt that this app cannot read is left out: Open on iPhone only, nothing
    /// confirmed.
    @Test func anUnreadablePolicyOrReceiptFailsClosed() throws {
        let json = """
            {"vault_id": "v1", "qid": "oKGio6SlpqeoqaqrrK2urw", "state": "settled", "asker_name": "Mac",
             "expires_at": 1790000300, "digest": "0807", "agent": "codex", "action": "read", "production": false,
             "problem": null, "policy": {"watch_policy": "allow_once"}, "receipt": {"outcome": "approved"}}
            """
        let run = try JSONDecoder().decode(WatchRun.self, from: Data(json.utf8))
        #expect(run.policy == nil)
        #expect(run.receipt == nil)
        #expect(WatchRunRules.phase(of: run, cardLoaded: true, progress: nil, allowBlock: nil, at: now) == .ended)
    }

    /// `watch_run_open` gives the run with its display card; `watch_run_prepare` its bytes.
    @Test func anOpenedRunAndAPreparationDecode() throws {
        let json = """
            {"vault_id": "v1", "qid": "oKGio6SlpqeoqaqrrK2urw", "state": "open", "asker_name": "MacBook Pro",
             "expires_at": 1790000300, "digest": "0807", "agent": "claude-code", "action": "deploy",
             "production": true, "problem": null, "policy": null, "receipt": null,
             "card": {"asker_device": "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", "created_at": 1790000000,
              "run": {"id": "42", "agent": "claude-code", "command": ["git", "push", "origin main"],
                      "cwd": "/Users/owner/shop", "env_names": ["GITHUB_TOKEN"], "purpose": "Ship it.",
                      "risk": "Pushes to the remote", "user_request": "Release.", "request_source": "prompt",
                      "agent_request": "", "remember": null},
              "question": {"items": [{"item_id": "12", "name": "GitHub", "production": true,
                                      "unconfirmed": false, "always_ask": false}],
                           "project": {"key": "/Users/owner/shop/.git", "label": "shop"}, "action": "deploy",
                           "production": true, "why": "Uses the token.", "valid_answers": ["once"]},
              "digest": "0807"}}
            """
        let opened = try JSONDecoder().decode(WatchOpenedRun.self, from: Data(json.utf8))
        #expect(opened.run.production == true && opened.run.policy == nil)
        // One argument with a space stays one argument.
        #expect(opened.card.run.command == ["git", "push", "origin main"])
        #expect(opened.card.question.items.first.map(WatchRunText.environment) == "Production")
        #expect(opened.card.digest == opened.run.digest)
        let prepared = try JSONDecoder().decode(
            WatchRunPrepared.self,
            from: Data("""
                {"bytes": "YWJj", "time": 1790000010, "digest": "0807", "policy_hash": "af45",
                 "needs_answer_key": true, "retry_before": 1790000060}
                """.utf8))
        #expect(prepared.needsAnswerKey && prepared.retryBefore == 1_790_000_060 && prepared.policyHash == "af45")
    }

    // MARK: - The phases

    @Test func thePhaseFollowsTheCard() {
        #expect(WatchRunRules.phase(of: nil, cardLoaded: false, progress: nil, allowBlock: nil, at: now) == .unavailable)
        // A problem: no control.
        #expect(WatchRunRules.phase(of: run(policy: nil, problem: "Update Apassy to read this question."),
            cardLoaded: false, progress: nil, allowBlock: nil, at: now) == .problem("Update Apassy to read this question."))
        // No policy: Open on iPhone only, also with the card.
        let bare = run(policy: nil)
        #expect(WatchRunRules.phase(of: bare, cardLoaded: true, progress: nil, allowBlock: nil, at: now)
            == .openOnIPhoneOnly(notes: [WatchRunText.noPolicy(bare)]))
        // No answer before the card.
        #expect(WatchRunRules.phase(of: run(), cardLoaded: false, progress: nil, allowBlock: nil, at: now) == .loading)
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: nil, allowBlock: nil, at: now)
            == .decide(allowOnce: true, notes: []))
        let denyOnly = run(policy: WatchPreview.policy(allowOnce: false, flags: ["irreversible"]))
        #expect(WatchRunRules.phase(of: denyOnly, cardLoaded: true, progress: nil, allowBlock: nil, at: now)
            == .decide(allowOnce: false, notes: [WatchRunText.denyOnly(denyOnly)]))
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: nil, allowBlock: WatchRunText.needsWrist, at: now)
            == .decide(allowOnce: false, notes: [WatchRunText.needsWrist]))
    }

    @Test func theConfirmationScreenNeedsAnOpenRunThatAllowsOnce() {
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: .confirming, allowBlock: nil, at: now) == .confirm)
        // Past the expiry, or after the Mac took Allow Once away: no confirmation.
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: .confirming, allowBlock: nil,
            at: now.addingTimeInterval(201)) == .expired)
        let denyOnly = run(policy: WatchPreview.policy(allowOnce: false))
        #expect(WatchRunRules.phase(of: denyOnly, cardLoaded: true, progress: .confirming, allowBlock: nil, at: now)
            == .decide(allowOnce: false, notes: [WatchRunText.denyOnly(denyOnly)]))
        #expect(WatchRunRules.phase(of: run(), cardLoaded: false, progress: .confirming, allowBlock: nil, at: now) == .loading)
    }

    @Test func aSentAnswerWaitsForTheMacThenIsNotConfirmed() {
        let sent = WatchRunProgress.sent(.deny, at: now)
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: sent, allowBlock: nil, at: now) == .sent)
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: sent, allowBlock: nil,
            at: now.addingTimeInterval(60)) == .notConfirmed)
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: .uncertain(.approve), allowBlock: nil, at: now)
            == .notConfirmed)
        // A run that ended without a verified receipt: no "Answered on", no control.
        #expect(WatchRunRules.phase(of: run(state: "settled"), cardLoaded: true, progress: nil, allowBlock: nil, at: now)
            == .ended)
        #expect(WatchRunRules.phase(of: run(state: "expired"), cardLoaded: true, progress: nil, allowBlock: nil, at: now)
            == .expired)
        #expect(WatchRunRules.phase(of: run(), cardLoaded: true, progress: .stopped("Answer on the Mac."), allowBlock: nil,
            at: now) == .answerElsewhere("Answer on the Mac."))
    }

    // MARK: - The results

    @Test func aVerifiedReceiptGivesTheResult() {
        func result(_ outcome: String, kind: String?, device: String = "iphone", byThisDevice: Bool = false)
            -> WatchRunResult
        {
            WatchRunRules.result(
                of: WatchRunReceipt(
                    outcome: outcome, deviceName: "Rafał’s iPhone", deviceKind: device, kind: kind, at: seconds,
                    byThisDevice: byThisDevice))
        }
        // "Allowed once" is a watch's Allow Once only (relay-questions-v1 section 22.7).
        #expect(result("approved", kind: "approve", device: "watch").outcome == .allowedOnce)
        #expect(result("approved", kind: "approve_once").outcome == .allowed)
        #expect(result("approved", kind: "approve").outcome == .allowed)
        #expect(result("approved", kind: "approve", device: "mac").headline == "Allowed")
        #expect(result("approved", kind: "approve_in_project").outcome == .allowed)
        #expect(result("denied", kind: "deny").outcome == .denied)
        #expect(result("timed_out", kind: nil).outcome == .expired)
        #expect(result("replaced", kind: nil).outcome == .replaced)
        #expect(result("invalidated", kind: nil).outcome == .invalidated)
        #expect(result("something new", kind: nil).outcome == .invalidated)
        #expect(result("denied", kind: "deny").answeredOn == "Rafał’s iPhone")
        // This watch: only when the core found this watch in the signed `answered_by`.
        let mine = result("approved", kind: "approve", device: "watch", byThisDevice: true)
        #expect(mine.byThisWatch && mine.answeredOn == "This watch" && mine.headline == "Allowed once")
        let otherWatch = result("approved", kind: "approve", device: "watch")
        #expect(!otherWatch.byThisWatch && otherWatch.answeredOn == "Rafał’s iPhone")
        let receipt = WatchRunReceipt(outcome: "approved", deviceName: "Mac\u{202E}evil", deviceKind: "mac", kind: "approve_once", at: seconds)
        #expect(WatchRunRules.result(of: receipt).answeredOn == "Mac\\u{202e}evil")
        let settled = run(state: "settled", receipt: receipt)
        guard case .result = WatchRunRules.phase(of: settled, cardLoaded: false, progress: nil, allowBlock: nil, at: now) else {
            Issue.record("not a result")
            return
        }
        #expect(WatchRunText.rowStatus(settled, at: now) == "Allowed")
    }

    // MARK: - Open on iPhone

    @Test func theLocatorCarriesFourFieldsOnly() {
        let locator = WatchRunLocator(
            team: "t_7k2m5q4x3c", asker: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d", qid: "oKGio6SlpqeoqaqrrK2urw",
            digest: String(repeating: "0a", count: 32))
        #expect(locator.isWellFormed)
        #expect(WatchRunLocator(message: locator.message) == locator)
        // Anything more, or a damaged field, is no locator.
        var fields = locator.message[WatchRunLocator.messageKey] as? [String: Any] ?? [:]
        fields["command"] = "rm -rf /"
        #expect(WatchRunLocator(message: [WatchRunLocator.messageKey: fields]) == nil)
        for broken in [
            WatchRunLocator(team: locator.team, asker: locator.asker, qid: locator.qid, digest: String(repeating: "0A", count: 32)),
            WatchRunLocator(team: locator.team, asker: locator.asker, qid: "not a qid", digest: locator.digest),
            WatchRunLocator(team: "", asker: locator.asker, qid: locator.qid, digest: locator.digest),
            WatchRunLocator(team: locator.team, asker: "Mac\u{202E}", qid: locator.qid, digest: locator.digest),
        ] {
            #expect(!broken.isWellFormed)
            #expect(WatchRunLocator(message: broken.message) == nil)
        }
        #expect(WatchRunLocator(message: [WatchHandoff.linkKey: "https://relay.example.test/join"]) == nil)
    }
}
