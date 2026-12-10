const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const https = require("node:https");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { PassThrough } = require("node:stream");
const { test } = require("node:test");
const { SignedXml } = require("xml-crypto");
const { DOMParser } = require("xmldom");

const soapNs = "http://www.w3.org/2003/05/soap-envelope";
const erpNs = "http://www.sukl.cz/erp/201704";
const signatureNs = "http://www.w3.org/2000/09/xmldsig#";
const id = "TESTABC12345";

function mockRequest(action, rootName = "ZalozeniPredpisuDotaz") {
	let sent = false;
	https.request = (options, respond) => {
		assert.equal(sent, false);
		sent = true;
		assert.equal(options.method, "POST");
		assert.equal(options.hostname, "cuer-soap.erecept.sukl.cz");
		assert.equal(options.path, "/");
		assert.equal(options.headers["Content-Type"], "application/soap+xml; charset=utf-8"
			+ (action === undefined ? "" : `; action="${action}"`));

		const req = new EventEmitter();
		req.end = xml => {
			const envelope = new DOMParser().parseFromString(xml).documentElement;
			assert.equal(envelope.namespaceURI, soapNs);
			const payload = envelope.getElementsByTagNameNS(soapNs, "Body")[0].firstChild;
			assert.equal(payload.localName, rootName);
			assert.equal(payload.namespaceURI, erpNs);

			const signature = new SignedXml();
			signature.keyInfoProvider = { getKey: () => fs.readFileSync("test-cert.pem") };
			signature.loadSignature(payload.getElementsByTagNameNS(signatureNs, "Signature")[0]);
			assert.equal(signature.checkSignature(payload.toString()), true, signature.validationErrors.join("; "));

			const response = new PassThrough();
			respond(response);
			const payloadXml = rootName === "ZalozeniPredpisuDotaz"
				? `<ZalozeniPredpisuOdpoved xmlns="${erpNs}"><Doklad><ID_Dokladu>${id}</ID_Dokladu></Doklad></ZalozeniPredpisuOdpoved>`
				: `<AppPingOdpoved xmlns="${erpNs}"/>`;
			response.end(`<s:Envelope xmlns:s="${soapNs}"><s:Body>${payloadXml}</s:Body></s:Envelope>`);
		};
		return req;
	};
	process.on("exit", () => assert.equal(sent, true));
}

function testRequest(title, { cli = false, action, rootName = "ZalozeniPredpisuDotaz" } = {}) {
	test(title, () => {
		const dir = fs.mkdtempSync(join(tmpdir(), "sukulent-prescription-"));
		try {
			execFileSync("openssl", [
				"req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
				"-subj", "/CN=Sukulent offline test", "-keyout", "test-key.pem", "-out", "test-cert.pem"
			], { cwd: dir, stdio: ["ignore", "ignore", "pipe"], timeout: 10000 });
			const pem = fs.readFileSync(join(dir, "test-key.pem"), "utf8") + fs.readFileSync(join(dir, "test-cert.pem"), "utf8");
			fs.writeFileSync(join(dir, "cert-person.pem"), pem);
			fs.writeFileSync(join(dir, "cert-sukl.pem"), pem);
			fs.writeFileSync(join(dir, "auth-username.txt"), "offline-user");
			fs.writeFileSync(join(dir, "auth-password.txt"), "offline-password");
			const prescription = rootName === "ZalozeniPredpisuDotaz";
			const fields = prescription ? "<Doklad><PlatnostDo>2030-01-10</PlatnostDo></Doklad>" : "";
			fs.writeFileSync(join(dir, "request.xml"), `<${rootName} xmlns="${erpNs}">${fields}</${rootName}>`);

			const args = cli ? ["--require", __filename, require.resolve("../src/main")]
				: [__filename, "--mock", action ?? ""];
			const result = spawnSync(process.execPath, args, {
				cwd: dir, encoding: "utf8", timeout: 15000,
				env: { ...process.env, SUKULENT_MOCK_ROOT: rootName, SUKULENT_EXPECT_ACTION: action ?? "" }
			});
			assert.ifError(result.error);
			assert.equal(result.status, 0, result.stderr);
			assert.equal(result.stderr, "");
			const reply = new DOMParser().parseFromString(fs.readFileSync(join(dir, "reply.xml"), "utf8")).documentElement;
			if (prescription) {
				assert.equal(reply.localName, "ZalozeniPredpisuOdpoved");
				assert.equal(reply.getElementsByTagNameNS(erpNs, "ID_Dokladu")[0].textContent.trim(), id);
				assert.equal(fs.readFileSync(join(dir, "qr.jpg")).readUInt16BE(0), 0xffd8);
			} else {
				assert.equal(reply.localName, "AppPingOdpoved");
				assert.equal(fs.existsSync(join(dir, "qr.jpg")), false);
			}
		} finally {
			fs.rmSync(dir, { recursive: true });
		}
	});
}

if (require.main === module && process.argv[2] === "--mock") {
	const soapAction = process.argv[3] || undefined;
	mockRequest(soapAction);
	require("../src/main").start({ soapAction }).catch(error => {
		console.error(error);
		process.exitCode = 1;
	});
} else if (require.main !== module) {
	mockRequest(process.env.SUKULENT_EXPECT_ACTION || undefined, process.env.SUKULENT_MOCK_ROOT);
} else {
	testRequest("keeps an unspecified action when called as a module");
	testRequest("uses the explicit action when called as a module", { action: "ZalozitPredpis" });
	testRequest("the CLI sends ZalozitPredpis without arguments", { cli: true, action: "ZalozitPredpis" });
	testRequest("the CLI does not add a prescription action to other requests", { cli: true, rootName: "CisChybDotaz" });
}
