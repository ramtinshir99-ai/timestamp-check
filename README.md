# Timestamp Camera - photo checker

A web page that checks the signed proof printed as a QR code on Timestamp Camera photos.
Everything runs in the visitor's browser. Nothing is uploaded or stored.

- `index.html` - the page
- `verify.js` - the checking code
- `keys.json` - the phones whose proofs are trusted (public keys only, nothing secret)
- `test.mjs` - run `node test.mjs` to test the checking code

To trust a new phone, add its entry from the app (Settings > Verification QR > My verification key) to `keys.json`.
