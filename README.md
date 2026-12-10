# sukulent
CLI tool for Electronic prescription as implemented in Czech Rep.

## eRecept endpoint

The production eRecept endpoint is `https://cuer-soap.erecept.sukl.cz/`.

Sukulent sends SOAP 1.2 requests with the `application/soap+xml` media type.
When you run `sukulent` without arguments, it reads `request.xml`.
For an eRecept `ZalozeniPredpisuDotaz` request, it adds `action="ZalozitPredpis"` to the HTTP header.
It writes the contents of the SOAP body, including any SOAP fault, to `reply.xml`.
If Sukulent cannot create the QR code, it reports the error and still saves the eRecept reply.

The [official migration notice](https://epreskripce.gov.cz/informace-o-zahajeni-vyuzivani-nove-technologicke-platformy-od-1-6-2026/)
lists 30 November 2026 as the end date for the old endpoint.

## Submit a prescription

Only an authorized doctor should run this script. Review the XML and check that the prescription does not already exist in eRecept.

From this checkout with the dependencies installed, run:

```bash
node scripts/submit-prescription.js "/path/to/Request.XML"
```

Keep the production certificates and `auth-*.txt` files in the same directory as the XML.
The script sends one request to production only if you enter `ODESLAT`.
It saves `reply.xml` in the same directory. If the result is unclear, check eRecept before you send the request again.

## Local prescription test

With the dependencies installed and `openssl` on your PATH, run `node --test test/prescription.test.js`.
The test uses a temporary certificate and a simulated reply. It does not contact SÚKL.

## Publishing to npm

In the [npm package settings](https://www.npmjs.com/package/sukulent/access),
add a GitHub Actions trusted publisher:

- Organization or user: `burgrp`
- Repository: `sukulent`
- Workflow filename: `publish.yml`
- Environment name: leave blank.
- Allowed actions: enable `npm publish`.

To publish a new version, increase the package version and push to `master`.
The workflow uses [trusted publishing](https://docs.npmjs.com/trusted-publishers/)
instead of an npm access token.
