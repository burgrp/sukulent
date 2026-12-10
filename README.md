# sukulent
CLI tool for Electronic prescription as implemented in Czech Rep.

## eRecept endpoint

The production eRecept endpoint is `https://cuer-soap.erecept.sukl.cz/`.

Sukulent sends SOAP 1.2 requests with the `application/soap+xml` media type.
It writes the contents of the SOAP body, including any SOAP fault, to `reply.xml`.
If Sukulent cannot create the QR code, it reports the error and still saves the eRecept reply.

The [official migration notice](https://epreskripce.gov.cz/informace-o-zahajeni-vyuzivani-nove-technologicke-platformy-od-1-6-2026/)
lists 30 November 2026 as the end date for the old endpoint.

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
