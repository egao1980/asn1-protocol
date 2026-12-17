# asn1-protocol

ASN.1 decode and encode in pure Common Lisp for [cl-stack](https://github.com/egao1980/cl-stack). Strict DER both ways, BER for reading. Built for X.509, PKCS #8, PKCS #10 and PKCS #12, where the input is often untrusted.

```lisp
(asdf:load-system "asn1-protocol")   ; package asn1-protocol, nickname asn1

;; Generic tree
(asn1:decode-der der)                        ; => #<NODE universal 16 sequence constructed>, end
(asn1:encode-der
 (asn1:make-node :sequence
                 (list (asn1:make-node :oid :ml-dsa-65)
                       (asn1:make-node :integer 5)
                       (asn1:make-explicit 0 (asn1:make-node :utf8-string "hi")))))

;; Schemas (X.509 ones ship in asn1-pkix)
(let ((cert (asn1:decode-asn1 'asn1-pkix:certificate der)))
  (getf (asn1:captured-value (getf cert :tbs-certificate)) :serial-number)
  (asn1:captured-der (getf cert :tbs-certificate)))   ; exact bytes the signature covers
(asn1:encode-asn1 'asn1-pkix:certificate cert)        ; byte-identical DER
```

## Value model

| ASN.1 | Lisp value |
|---|---|
| BOOLEAN | `t` / `nil` |
| INTEGER, ENUMERATED | integer (bignums) |
| BIT STRING | `bit-string` (`bit-string-octets`, `bit-string-unused-bits`, `bit-string-bit`) |
| OCTET STRING | `(simple-array (unsigned-byte 8) (*))` |
| NULL | `nil` |
| OBJECT IDENTIFIER | dotted string; encoders also take a registry keyword |
| UTF8String, PrintableString, IA5String, VisibleString, NumericString, BMPString, UniversalString | string (charset checked in DER and BER: an octet outside it is an `asn1-parse-error`) |
| T61String | string, read as ISO 8859-1 (as OpenSSL does) |
| UTCTime, GeneralizedTime | universal time; fractions of a second as a rational |
| SEQUENCE, SET, tagged, unknown | node with children, or raw content octets |

Every element is a `node`: `node-class` (`:universal` `:application` `:context` `:private`), `node-tag`, `node-type`, `node-constructed-p`, `node-value` / `node-children`. Parsed nodes keep their input: `node-der` returns the exact bytes, `node-offset` the position. `encode-der` re-encodes from the values, so DER input comes back byte for byte; BER input comes back as DER. `encode-der` sorts SET / SET OF into DER order.

## Schemas

`define-asn1-type` writes an ASN.1 module down as Lisp data:

```lisp
(asn1:define-asn1-type algorithm-identifier
  (:sequence (algorithm :oid)
             (parameters :any :optional t)))

(asn1:define-asn1-type tbs-certificate
  (:sequence (version (:explicit 0 :integer) :default 0)
             (serial-number :integer)
             ...
             (extensions (:explicit 3 extensions) :optional t)))
```

Forms: universal type keywords, `:any` (kept as a node), type names, `(:sequence field*)`, `(:set field*)`, `(:sequence-of type)`, `(:set-of type)`, `(:choice (name type)*)`, `(:explicit tag type)`, `(:implicit tag type)` (both take `:class`), `(:named-bits name*)`, `(:octet-string-containing type)`, `(:bit-string-containing type)`, `(:captured type)`. A field is `(name type [:optional t] [:default value])`.

SEQUENCE and SET decode to a plist keyed by field keywords; CHOICE to `(alternative value)`; named bits to a list of names. `decode-asn1` / `encode-asn1` work on octets, `node-to-value` / `value-to-node` on nodes. DEFAULT values are left out on encode, as DER requires.

`asn1-pkix` (package `asn1-protocol/pkix`) has RFC 5280 certificates and extensions (general names, basic constraints, key usage, EKU, key identifiers), PKCS #8 / RFC 5958 keys (plain and encrypted, PBES2 / PBKDF2 parameters), EC and RSA key structures, PKCS #10 requests, CMS content info and PKCS #12 (PFX, safe bags).

## OIDs

`oid-name` and `oid-from-name` map dotted OIDs to keywords and back (`register-oid` adds more). The registry has X.520 attributes, PKIX extensions and EKU purposes, hashes, RSA / EC / EdDSA, AES and HMAC, PKCS #5 / #7 / #9 / #12, and the post-quantum sets from NIST CSOR: ML-DSA-44/65/87, ML-KEM-512/768/1024, SLH-DSA (SHA2 and SHAKE, s and f), HashML-DSA and HashSLH-DSA.

## Untrusted input

DER mode (the default) rejects non-minimal lengths and integers, indefinite lengths, constructed strings, unsorted SET OF, non-canonical booleans, times and BIT STRING padding, encoded DEFAULT values and named bit strings with trailing zeros. `:mode :ber` reads all of those.

Limits are special variables; bind them around a call (`nil` turns one off):

| Variable | Default |
|---|---|
| `*max-input-length*` | 16 MiB |
| `*max-depth*` | 64 nested constructed elements |
| `*max-elements*` | 200000 elements per call |

Lengths are checked against the input before anything is allocated. OID arcs are capped at 64 octets, GeneralizedTime fractions at 64 digits.

## Conditions

| Condition | When | Restarts |
|---|---|---|
| `asn1-error` | root of all of them | |
| `asn1-parse-error` | malformed input; `asn1-parse-error-offset`, `-path`, `-reason` | |
| `asn1-truncated` | input ends inside an element | |
| `asn1-der-violation` | valid BER that DER forbids | `continue` accepts it |
| `asn1-schema-mismatch` | input does not fit the schema | `use-value` supplies the field |
| `asn1-limit-exceeded` | a limit above was passed | `continue` ignores it once |
| `asn1-encode-error` | a value cannot be encoded as its type | |
| `asn1-unknown-oid-name` | `oid-from-name` of an unknown keyword | `use-value` |
| `asn1-unknown-type` | a schema names an undefined type | `use-value` |

Decoders signal nothing else: a property test feeds thousands of mutated certificates, keys and PKCS #12 files (and random bytes) through every decoder and fails on any other condition or on a slow example.

## Tests

```sh
cl-repo test
```

Fixtures and gold files come from `tests/fixtures/gen-fixtures.py` (Python `asn1crypto` + PyCA `cryptography`, OpenSSL 3.5+ for SLH-DSA): RSA, EC, Ed25519, ML-DSA and ML-KEM certificates, PKCS #8 keys (plain, encrypted, ML-DSA, ML-KEM, SLH-DSA), a CSR, a PKCS #12 file and the 113 Mozilla roots from `certifi`. Every fixture parses to the same tree and fields as asn1crypto and re-encodes byte for byte.

```sh
uv run --with asn1crypto --with cryptography --with certifi python tests/fixtures/gen-fixtures.py
```

## License

MIT
