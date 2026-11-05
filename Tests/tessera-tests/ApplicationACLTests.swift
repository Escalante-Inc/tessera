import Testing
import Logging
import Foundation
import NIO
import RAW
import RAW_base64
import RAW_dh25519
import RAW_ed25519
import bedrock
import QuickLMDB
import nostr_kit_swift
@testable import tessera_core

@Suite("Application ACL", .serialized)
class ApplicationACLTests {
	let cliLogger:Logger
	let base:Path
	let tesseraDB:TesseraDB

	let aliceEd25519PublicKey:PublicKey
	let aliceEd25519PrivateKey:MemoryGuarded<RAW_ed25519.PrivateKey>

	let bobEd25519PublicKey:PublicKey
	let bobEd25519PrivateKey:MemoryGuarded<RAW_ed25519.PrivateKey>

	// Mallory is a *registered* relay user who has never written to anyone
	// else's application — the adversary from the cross-tenant read scenario.
	let malloryEd25519PublicKey:PublicKey
	let malloryEd25519PrivateKey:MemoryGuarded<RAW_ed25519.PrivateKey>

	init() throws {
		var buildLogger = Logger(label:"\(String(describing:Self.self))")
		buildLogger.logLevel = .error
		cliLogger = buildLogger

		// Isolated temporary base — never the home directory or a real relay db.
		let tempBase = FileManager.default.temporaryDirectory.appendingPathComponent("tessera-acl-tests", isDirectory: true)
		try? FileManager.default.removeItem(at: tempBase)
		try FileManager.default.createDirectory(at: tempBase, withIntermediateDirectories: true)
		base = Path(tempBase.path)

		(aliceEd25519PublicKey, aliceEd25519PrivateKey) = try RAW_ed25519.generateKeys(secretKey: Self.aliceStaticPrivateKey)
		(bobEd25519PublicKey, bobEd25519PrivateKey) = try RAW_ed25519.generateKeys(secretKey: Self.bobStaticPrivateKey)
		(malloryEd25519PublicKey, malloryEd25519PrivateKey) = try RAW_ed25519.generateKeys(secretKey: Self.malloryStaticPrivateKey)

		self.tesseraDB = try TesseraDB.openTessera(base: base, memoryMapSize: size_t(1024 * 1024 * 1024), logLevel: .error)
	}

	deinit {
		try? FileManager.default.removeItem(at: FileManager.default.temporaryDirectory.appendingPathComponent("tessera-acl-tests", isDirectory: true))
	}

	static let aliceStaticPrivateKey = memoryGuardedKey(fromBase64: "8DFnI7tPWLl4WmuEp4T5KVuKMW6iyjRdTb3IVaDe+kI=")
	static let bobStaticPrivateKey = memoryGuardedKey(fromBase64: "SD/y8yQa/DgiYRnDI9vJEiGezNn4yLd/4yL9OLnej0A=")
	static let malloryStaticPrivateKey = memoryGuardedKey(fromBase64: "EEug1Qbe4WjR1TDq4iN4Ce4Rh5iN4aDR407/e5bQgW4=")

	private func register(_ name:String, _ key:PublicKey, _ secret:MemoryGuarded<RAW_ed25519.PrivateKey>) throws {
		let profile = try UnsignedEvent(publicKey: key, tags: [ReadAccessLevels(value: UserAccessLevel(accessLevels: [0])), WriteAccessLevels(value: UserAccessLevel(accessLevels: [0]))], application: 0, kind: 0, content: ByteBuffer(string: name)).sign(as: secret)
		try tesseraDB.scribeNewUser(signedEvent: profile, logLevel: .error)
	}

	private func publish(_ key:PublicKey, _ secret:MemoryGuarded<RAW_ed25519.PrivateKey>, application:UInt16, kind:UInt32, content:String) throws {
		let event = try UnsignedEvent(publicKey: key, tags: [], application: NOSTR_application(RAW_native: application), kind: NOSTR_kind(RAW_native: kind), content: ByteBuffer(string: content)).sign(as: secret)
		try tesseraDB.scribeNewEvent(signedEvent: event, logLevel: .error)
	}

	@Test func firstWriterAdoptsApplication() throws {
		try register("Alice", aliceEd25519PublicKey, aliceEd25519PrivateKey)
		try publish(aliceEd25519PublicKey, aliceEd25519PrivateKey, application: 1, kind: 10000, content: "alice app1")
		#expect(try tesseraDB.isApplicationMember(user: aliceEd25519PublicKey, application: NOSTR_application(RAW_native: 1)))
		#expect(!(try tesseraDB.isApplicationMember(user: bobEd25519PublicKey, application: NOSTR_application(RAW_native: 1))))
	}

	@Test func nonMemberWriteIsRejected() throws {
		try register("Alice", aliceEd25519PublicKey, aliceEd25519PrivateKey)
		try register("Bob", bobEd25519PublicKey, bobEd25519PrivateKey)
		try publish(aliceEd25519PublicKey, aliceEd25519PrivateKey, application: 1, kind: 10000, content: "alice app1")
		// Bob is registered but not a member of application 1 — junk-write membership
		// acquisition is denied.
		#expect(throws: ApplicationACLError.notMember) {
			try publish(bobEd25519PublicKey, bobEd25519PrivateKey, application: 1, kind: 10000, content: "bob app1")
		}
	}

	@Test func grantEnablesWriteAndRevokeDisables() throws {
		try register("Alice", aliceEd25519PublicKey, aliceEd25519PrivateKey)
		try register("Bob", bobEd25519PublicKey, bobEd25519PrivateKey)
		try publish(aliceEd25519PublicKey, aliceEd25519PrivateKey, application: 1, kind: 10000, content: "alice app1")

		try tesseraDB.grantApplication(user: bobEd25519PublicKey, application: NOSTR_application(RAW_native: 1))
		try publish(bobEd25519PublicKey, bobEd25519PrivateKey, application: 1, kind: 10000, content: "bob app1")
		#expect(try tesseraDB.isApplicationMember(user: bobEd25519PublicKey, application: NOSTR_application(RAW_native: 1)))

		try tesseraDB.revokeApplication(user: bobEd25519PublicKey, application: NOSTR_application(RAW_native: 1))
		#expect(!(try tesseraDB.isApplicationMember(user: bobEd25519PublicKey, application: NOSTR_application(RAW_native: 1))))
		#expect(throws: ApplicationACLError.notMember) {
			try publish(bobEd25519PublicKey, bobEd25519PrivateKey, application: 1, kind: 10000, content: "bob app1 again")
		}
	}

	@Test func queryFiltersNonMemberApplications() throws {
		try register("Alice", aliceEd25519PublicKey, aliceEd25519PrivateKey)
		try register("Mallory", malloryEd25519PublicKey, malloryEd25519PrivateKey)
		try publish(aliceEd25519PublicKey, aliceEd25519PrivateKey, application: 1, kind: 10000, content: "alice app1 secret")
		try publish(malloryEd25519PublicKey, malloryEd25519PrivateKey, application: 2, kind: 10000, content: "mallory app2")

		// Alice (a member of application 1) sees its events.
		let aliceEvents = try tesseraDB.queryEventsBySmartFilter(filters: [Filter(applications: [NOSTR_application(RAW_native: 1)], kinds: [NOSTR_kind(RAW_native: 10000)])], user: aliceEd25519PublicKey)
		#expect(aliceEvents.count == 1)
		#expect(aliceEvents.first?.unsignedEvent.publicKey == aliceEd25519PublicKey)

		// Mallory must not read application 1's events — REQ returns them filtered out.
		let malloryFiltered = try tesseraDB.queryEventsBySmartFilter(filters: [Filter(applications: [NOSTR_application(RAW_native: 1)], kinds: [NOSTR_kind(RAW_native: 10000)])], user: malloryEd25519PublicKey)
		#expect(malloryFiltered.isEmpty)

		// Without an applications clause, Mallory gets only her own application's data.
		let malloryBroad = try tesseraDB.queryEventsBySmartFilter(filters: [Filter(kinds: [NOSTR_kind(RAW_native: 10000)])], user: malloryEd25519PublicKey)
		#expect(malloryBroad.count == 1)
		#expect(malloryBroad.first?.unsignedEvent.publicKey == malloryEd25519PublicKey)
	}

	@Test func dumbQueryFiltersNonMemberApplications() throws {
		try register("Alice", aliceEd25519PublicKey, aliceEd25519PrivateKey)
		try register("Mallory", malloryEd25519PublicKey, malloryEd25519PrivateKey)
		try publish(aliceEd25519PublicKey, aliceEd25519PrivateKey, application: 1, kind: 10000, content: "alice app1 secret")

		let fetchAll = Filter(applications: [NOSTR_application(RAW_native: 1)], kinds: [NOSTR_kind(RAW_native: 10000)], limit: NOSTR_filter_limit(RAW_native: 50))
		let aliceEvents = try tesseraDB.queryEventsByDumbFilter(filters: [fetchAll], user: aliceEd25519PublicKey)
		#expect(aliceEvents.count == 1)
		let malloryEvents = try tesseraDB.queryEventsByDumbFilter(filters: [fetchAll], user: malloryEd25519PublicKey)
		#expect(malloryEvents.isEmpty)
	}

	@Test func coTenantGrantOrderMatters() throws {
		// Regression for the application-ACL write gate: an application's first
		// writer adopts it; subsequent co-tenants must be granted membership
		// BEFORE their first write, or the write is rejected with .notMember.
		try register("Alice", aliceEd25519PublicKey, aliceEd25519PrivateKey)
		try register("Bob", bobEd25519PublicKey, bobEd25519PrivateKey)
		try register("Admin", malloryEd25519PublicKey, malloryEd25519PrivateKey)

		let aliceNote = try UnsignedEvent(publicKey: aliceEd25519PublicKey, date: NOSTR_date(date: Calendar.current.date(byAdding: .day, value: -1, to: Date())!), tags: [], application: NOSTR_application(RAW_native: 0), kind: NOSTR_kind(RAW_native: 10000), content: ByteBuffer(string: "Alice Content")).sign(as: aliceEd25519PrivateKey)
		try tesseraDB.scribeNewEvent(signedEvent: aliceNote, logLevel: .error)

		// Grants must precede any non-member's write into application 0.
		try tesseraDB.grantApplication(user: bobEd25519PublicKey, application: NOSTR_application(RAW_native: 0))
		try tesseraDB.grantApplication(user: malloryEd25519PublicKey, application: NOSTR_application(RAW_native: 0))

		let bobNote = try UnsignedEvent(publicKey: bobEd25519PublicKey, date: NOSTR_date(date: Date()), tags: [DTag(value: "testUniqueDTag")], application: NOSTR_application(RAW_native: 1), kind: NOSTR_kind(RAW_native: 30000), content: ByteBuffer(string: "Bob Content")).sign(as: bobEd25519PrivateKey)
		try tesseraDB.scribeNewEvent(signedEvent: bobNote, logLevel: .error)
		let adminNote = try UnsignedEvent(publicKey: malloryEd25519PublicKey, date: NOSTR_date(date: Calendar.current.date(byAdding: .day, value: 1, to: Date())!), tags: [], application: NOSTR_application(RAW_native: 0), kind: NOSTR_kind(RAW_native: 10000), content: ByteBuffer(string: "Admin Content")).sign(as: malloryEd25519PrivateKey)
		try tesseraDB.scribeNewEvent(signedEvent: adminNote, logLevel: .error)

		#expect(try tesseraDB.isApplicationMember(user: aliceEd25519PublicKey, application: NOSTR_application(RAW_native: 0)))
		let deletion = try UnsignedEvent(publicKey: aliceEd25519PublicKey, tags: [EventRefTag(value: aliceNote.unsignedEvent.id)], application: NOSTR_application(RAW_native: 0), kind: NOSTR_kind(RAW_native: 5), content: ByteBuffer()).sign(as: aliceEd25519PrivateKey)
		try tesseraDB.scribeNewEvent(signedEvent: deletion, logLevel: .error)
	}

	@Test func seedRecreatesMembershipFromAuthors() throws {
		try register("Alice", aliceEd25519PublicKey, aliceEd25519PrivateKey)
		try publish(aliceEd25519PublicKey, aliceEd25519PrivateKey, application: 1, kind: 10000, content: "alice app1")
		#expect(try tesseraDB.isApplicationMember(user: aliceEd25519PublicKey, application: NOSTR_application(RAW_native: 1)))

		// Simulate a lost ACL (pre-migration database): empty the membership,
		// then the seed must restore it from the event authors.
		try tesseraDB.revokeApplication(user: aliceEd25519PublicKey, application: NOSTR_application(RAW_native: 1))
		#expect(!(try tesseraDB.isApplicationMember(user: aliceEd25519PublicKey, application: NOSTR_application(RAW_native: 1))))
		let seeded = try tesseraDB.seedApplicationACLFromAuthors(logLevel: .error)
		#expect(seeded >= 1)
		#expect(try tesseraDB.isApplicationMember(user: aliceEd25519PublicKey, application: NOSTR_application(RAW_native: 1)))
	}
}
