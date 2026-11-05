import Logging
import Foundation
import NIO
import RAW
import RAW_base64
import RAW_dh25519
import bedrock
import QuickLMDB
import nostr_kit_swift

/// Thrown when a peer attempts to write into an application it is not a
/// member of (the relay maps the error to a NOTICE).
public enum ApplicationACLError: Swift.Error {
	case notMember
}

extension TesseraDB {
	/// Returns the members authorized for `application`.
	@MDB_transact(.readOnly)
	public func applicationMembers(application: NOSTR_application) throws -> [PublicKey] {
		var members: [PublicKey] = []
		try #cursor(TesseraDB.self, database: \.applicationACL) { cursor in
			guard try cursor.containsEntry(key: application) else { return }
			members.append(try cursor.opSet(key: application))
			while let next = try? cursor.opNextDup() {
				members.append(next)
			}
		}
		return members
	}

	/// Whether `user` is a member of `application`. Read path gate for both
	/// REQ queries and live subscription fan-out: an event whose application
	/// the requesting transport peer does not belong to must never be served.
	@MDB_transact(.readOnly)
	public func isApplicationMember(user: PublicKey, application: NOSTR_application) throws -> Bool {
		var isMember = false
		try #cursor(TesseraDB.self, database: \.applicationACL) { cursor in
			guard try cursor.containsEntry(key: application) else { return }
			var current = try cursor.opSet(key: application)
			while true {
				if current == user {
					isMember = true
					return
				}
				guard let next = try? cursor.opNextDup() else { return }
				current = next
			}
		}
		return isMember
	}

	/// Drops every event whose application `user` is not a member of.
	///
	/// Applied to the result set of both query paths (dumb and smart). This
	/// closes the cross-tenant read hole for arc-kind data: kinds below 40,000
	/// bypass the access-level gates by design, so the application membership
	/// is the only per-user boundary for them. Events are filtered (not
	/// rejected) so a mixed filter simply yields the member applications' data.
	///
	/// The user's authorized-application set is computed once per query — a
	/// single ACL pass — instead of one nested lookup per distinct
	/// application, so large result sets stay cheap.
	public func filterEventsByApplicationMembership(_ events: [TesseraSignedEvent], user: PublicKey) throws -> [TesseraSignedEvent] {
		let authorized = try authorizedApplications(user: user)
		return events.filter { authorized.contains($0.unsignedEvent.application) }
	}

	/// The applications `user` is a member of, from one ACL scan.
	public func authorizedApplications(user: PublicKey) throws -> [NOSTR_application] {
		var authorized: [NOSTR_application] = []
		try scanApplicationACL { application, members in
			if members.contains(user) { authorized.append(application) }
		}
		return authorized
	}

	/// Walks the entire ACL, invoking `body` with each application's members.
	@MDB_transact(.readOnly)
	public func scanApplicationACL(_ body: (NOSTR_application, [PublicKey]) throws -> Void) throws {
		try #cursor(TesseraDB.self, database: \.applicationACL) { cursor in
			guard let (key, first) = try? cursor.opFirst(returning: (key: NOSTR_application, value: PublicKey).self) else { return }
			var members = [first]
			var currentKey = key
			while let next = try? cursor.opNextDup() {
				members.append(next)
			}
			try body(currentKey, members)
			while let (nextKey, nextMember) = try? cursor.opNextNoDup(returning: (key: NOSTR_application, value: PublicKey).self) {
				currentKey = nextKey
				members = [nextMember]
				while let next = try? cursor.opNextDup() {
					members.append(next)
				}
				try body(currentKey, members)
			}
		}
	}

	/// Write-path gate: the author must already be a member of the
	/// application. An application with no members is **adopted** — its first
	/// writer becomes the founding member. This prevents an unaffiliated peer
	/// from buying read access by writing junk into someone else's
	/// application: once an application has members, only members may write.
	@MDB_transact(.readWrite)
	public func checkApplicationWriteAccess(user: PublicKey, application: NOSTR_application) throws {
		var members: [PublicKey] = []
		try #cursor(TesseraDB.self, database: \.applicationACL) { cursor in
			guard try cursor.containsEntry(key: application) else { return }
			members.append(try cursor.opSet(key: application))
			while let next = try? cursor.opNextDup() {
				members.append(next)
			}
		}
		if members.isEmpty {
			try #store(TesseraDB.self, database: \.applicationACL, key: application, value: user)
		} else if !members.contains(user) {
			throw ApplicationACLError.notMember
		}
	}

	/// Adds `user` to `application`'s membership. Idempotent.
	@MDB_transact(.readWrite)
	public func grantApplication(user: PublicKey, application: NOSTR_application) throws {
		var isMember = false
		try #cursor(TesseraDB.self, database: \.applicationACL) { cursor in
			guard try cursor.containsEntry(key: application) else { return }
			var current = try cursor.opSet(key: application)
			while true {
				if current == user {
					isMember = true
					return
				}
				guard let next = try? cursor.opNextDup() else { return }
				current = next
			}
		}
		guard !isMember else { return }
		try #store(TesseraDB.self, database: \.applicationACL, key: application, value: user)
	}

	/// Removes `user` from `application`'s membership. Idempotent.
	/// Revoking every member returns the application to the adoptable state
	/// (the next writer claims it) — revoke selectively, not wholesale.
	@MDB_transact(.readWrite)
	public func revokeApplication(user: PublicKey, application: NOSTR_application) throws {
		try #delete(TesseraDB.self, database: \.applicationACL, key: application, value: user)
	}

	/// Lists every application that has ACL members, with its members.
	@MDB_transact(.readOnly)
	public func listApplicationACL() throws -> [(application: NOSTR_application, members: [PublicKey])] {
		var apps: [NOSTR_application] = []
		try #cursor(TesseraDB.self, database: \.applicationACL) { cursor in
			guard let (key, _) = try? cursor.opFirst(returning: (key: NOSTR_application, value: PublicKey).self) else { return }
			apps.append(key)
			while let (nextKey, _) = try? cursor.opNextNoDup(returning: (key: NOSTR_application, value: PublicKey).self) {
				apps.append(nextKey)
			}
		}
		var result: [(application: NOSTR_application, members: [PublicKey])] = []
		for application in apps {
			result.append((application, try applicationMembers(application: application)))
		}
		return result
	}

	/// One-time migration: for every application that has stored events but no
	/// ACL members, seed its membership from the distinct authors of its
	/// events. This preserves the pre-ACL effective trust (every author could
	/// already read the application) while closing the hole for peers who have
	/// never written. Called once at relay startup; a no-op once seeded
	/// (idempotent), and the admin can tighten membership afterwards.
	@MDB_transact(.readWrite)
	@discardableResult
	public func seedApplicationACLFromAuthors(logLevel: Logger.Level) throws -> Int {
		var logger = log
		logger.logLevel = logLevel

		// Pass 1: collect every application's event ids from the index.
		var appEvents: [(application: NOSTR_application, ids: [NOSTR_id])] = []
		try #cursor(TesseraDB.self, database: \.applicationIndex) { cursor in
			guard let (key, firstID) = try? cursor.opFirst(returning: (key: NOSTR_application, value: NOSTR_id).self) else { return }
			appEvents.append((key, [firstID]))
			while let id = try? cursor.opNextDup() {
				appEvents[appEvents.count - 1].ids.append(id)
			}
			while let (nextKey, nextID) = try? cursor.opNextNoDup(returning: (key: NOSTR_application, value: NOSTR_id).self) {
				appEvents.append((nextKey, [nextID]))
				while let id = try? cursor.opNextDup() {
					appEvents[appEvents.count - 1].ids.append(id)
				}
			}
		}

		// Pass 2: for unseeded applications, resolve authors and store them.
		var seededCount = 0
		for (application, ids) in appEvents {
			var hasMembers = false
			try #cursor(TesseraDB.self, database: \.applicationACL) { cursor in
				hasMembers = try cursor.containsEntry(key: application)
			}
			guard !hasMembers else { continue }

			var authors = Set<PublicKey>()
			for id in ids {
				if let event = try #load(TesseraDB.self, database: \.signedEvents, key: id) {
					authors.insert(event.unsignedEvent.publicKey)
				}
			}
			for author in authors.sorted(by: { String(RAW_base64.encode($0)) < String(RAW_base64.encode($1)) }) {
				try #store(TesseraDB.self, database: \.applicationACL, key: application, value: author)
				seededCount += 1
			}
			if !authors.isEmpty {
				logger.info("seeded application \(application.RAW_native()) ACL with \(authors.count) existing author(s)")
			}
		}
		return seededCount
	}
}
