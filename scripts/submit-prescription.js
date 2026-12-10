const { readFile } = require("node:fs/promises");
const { dirname, resolve } = require("node:path");
const { createInterface } = require("node:readline/promises");
const { DOMParser } = require("xmldom");
const { start } = require("../src/main");

const erpNs = "http://www.sukl.cz/erp/201704";

async function main() {
	if (process.argv.length !== 3 || !process.stdin.isTTY || !process.stdout.isTTY) {
		throw new Error("Použití v interaktivním terminálu: node scripts/submit-prescription.js <cesta-k-XML>");
	}

	const path = resolve(process.argv[2]);
	const xml = await readFile(path, "utf8");
	const root = new DOMParser({ errorHandler: () => { throw new Error("Požadavek není platné XML."); } })
		.parseFromString(xml, "application/xml").documentElement;
	if (root?.localName !== "ZalozeniPredpisuDotaz" || root.namespaceURI !== erpNs) {
		throw new Error("XML musí mít kořenový element ZalozeniPredpisuDotaz v oboru názvů eReceptu.");
	}

	console.log(`Produkční SÚKL: https://cuer-soap.erecept.sukl.cz/\nVstup: ${path}`);
	console.log("Zkontrolujte obsah XML a ověřte, že recept už v eReceptu není.");
	const prompt = createInterface({ input: process.stdin, output: process.stdout });
	let answer;
	try {
		answer = await prompt.question("Pokud chcete založit skutečný recept, napište ODESLAT: ");
	} finally {
		prompt.close();
	}
	if (answer !== "ODESLAT") {
		console.log("Nic nebylo odesláno.");
		return;
	}

	process.chdir(dirname(path));
	const reply = await start({ requestXml: xml, soapAction: "ZalozitPredpis" });
	const response = new DOMParser().parseFromString(reply, "application/xml").documentElement;
	const id = response?.getElementsByTagNameNS(erpNs, "ID_Dokladu")[0]?.textContent.trim();
	if (response?.localName !== "ZalozeniPredpisuOdpoved" || response.namespaceURI !== erpNs || !id) {
		throw new Error("Založení nebylo potvrzeno. Zkontrolujte reply.xml a stav v eReceptu. Požadavek neposílejte znovu naslepo.");
	}
	console.log("SÚKL vrátil identifikátor receptu. Najdete ho v reply.xml.");
}

main().catch(error => {
	console.error(error.message);
	process.exitCode = 1;
});
