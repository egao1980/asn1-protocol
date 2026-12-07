"""Make the ASN.1 fixtures and gold files with PyCA cryptography + asn1crypto.

  uv run --with asn1crypto --with cryptography --with certifi \
      python tests/fixtures/gen-fixtures.py

Needs an `openssl` 3.5+ on PATH for the SLH-DSA key (any 3.5+ build has it).

Writes DER files in this directory and:
  gold.sexp        generic TLV tree per fixture, decoded by asn1crypto
  x509-gold.sexp   X.509 / PKCS#8 / PKCS#12 / CSR fields, by asn1crypto
  roots.der        Mozilla roots (certifi), concatenated DER
  oids-gold.sexp   PQ / signature OIDs as OpenSSL names them

Keys are random, so a re-run rewrites every fixture and gold file.
"""

import datetime
import ipaddress
import pathlib
import re
import subprocess
import tempfile

import certifi
from asn1crypto import cms, core, csr, keys, parser, pem, x509 as ax509  # noqa: F401
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = pathlib.Path(__file__).resolve().parent
UNIX_TO_UT = 2208988800  # seconds 1900-01-01 .. 1970-01-01
NB = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


def write(name, data):
    (HERE / name).write_bytes(data)
    return data


# ---------------------------------------------------------------------------
# Lisp printing
# ---------------------------------------------------------------------------

def lstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def hexs(b):
    return lstr(bytes(b).hex())


def ut(dt):
    return int(dt.timestamp()) + UNIX_TO_UT


CLASSES = {0: ":universal", 1: ":application", 2: ":context", 3: ":private"}

STRING_TYPES = {
    12: core.UTF8String, 18: core.NumericString, 19: core.PrintableString,
    22: core.IA5String, 26: core.VisibleString, 30: core.BMPString,
    28: core.UniversalString,
}


def value_of(tag, data):
    """Primitive universal value as asn1crypto reads it, in Lisp syntax."""
    if tag == 1:
        return ":true" if core.Boolean.load(data).native else ":false"
    if tag in (2, 10):
        return str(core.Integer.load(b"\x02" + data[1:]).native)
    if tag == 3:
        bs = core.OctetBitString.load(data)
        contents = bs.contents
        return "(:bits %d %s)" % (contents[0], hexs(contents[1:]))
    if tag == 4:
        return hexs(core.OctetString.load(data).native)
    if tag == 5:
        return ":null"
    if tag == 6:
        return lstr(core.ObjectIdentifier.load(data).dotted)
    if tag == 20:  # T61String: read as ISO 8859-1, as OpenSSL does
        return lstr(core.TeletexString.load(data).contents.decode("latin-1"))
    if tag in STRING_TYPES:
        return lstr(STRING_TYPES[tag].load(data).native)
    if tag == 23:
        return str(ut(core.UTCTime.load(data).native))
    if tag == 24:
        return str(ut(core.GeneralizedTime.load(data).native))
    return None


def tree(data, start=0, end=None):
    """Lisp forms for each TLV in data[start:end]."""
    end = len(data) if end is None else end
    out = []
    off = start
    while off < end:
        (cls, method, tag, header, contents, trailer), nxt = parser._parse(data, end, off)
        tlv = data[off:nxt]
        if method == 1:
            inner = " ".join(tree(contents))
            out.append("(%s %d t (%s))" % (CLASSES[cls], tag, inner))
        else:
            v = value_of(tag, header + contents) if cls == 0 else None
            if v is None:
                v = "(:raw %s)" % hexs(contents)
            out.append("(%s %d nil %s)" % (CLASSES[cls], tag, v))
        off = nxt
    return out


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def name(pairs):
    return x509.Name([x509.NameAttribute(oid, v, *rest) for oid, v, *rest in pairs])


def build(subject, issuer, pub, signer, serial, *, algorithm=hashes.SHA256(),
          not_after=None, ext=()):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
         .public_key(pub).serial_number(serial).not_valid_before(NB)
         .not_valid_after(not_after or NB + datetime.timedelta(days=3650)))
    for e, critical in ext:
        b = b.add_extension(e, critical=critical)
    return b.sign(signer, algorithm).public_bytes(ser.Encoding.DER)


def pkcs8(key, password=None):
    enc = ser.BestAvailableEncryption(password) if password else ser.NoEncryption()
    return key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, enc)


def spki(pub):
    return pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def openssl_key(alg):
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "k.der"
        subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-outform", "DER",
                        "-out", str(p)], check=True)
        return p.read_bytes()


def make_fixtures():
    files = {}
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = name([(NameOID.COUNTRY_NAME, "NL"), (NameOID.ORGANIZATION_NAME, "ASN.1 Test"),
                    (NameOID.COMMON_NAME, "ASN.1 Test CA")])
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    files["rsa-ca.der"] = build(ca_name, ca_name, ca_key.public_key(), ca_key, 1, ext=[
        (x509.BasicConstraints(ca=True, path_length=1), True),
        (x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                       crl_sign=True, encipher_only=False, decipher_only=False), True),
        (ski, False)])

    ec_key = ec.generate_private_key(ec.SECP256R1())
    files["ec-leaf.der"] = build(
        name([(NameOID.COMMON_NAME, "leaf.example")]), ca_name, ec_key.public_key(), ca_key,
        0x0123456789ABCDEF0123456789ABCDEF, ext=[
            (x509.SubjectAlternativeName([
                x509.DNSName("leaf.example"), x509.DNSName("*.leaf.example"),
                x509.IPAddress(ipaddress.ip_address("192.0.2.7")),
                x509.IPAddress(ipaddress.ip_address("2001:db8::1")),
                x509.RFC822Name("ops@leaf.example"),
                x509.UniformResourceIdentifier("https://leaf.example/")]), False),
            (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                    ExtendedKeyUsageOID.CLIENT_AUTH]), False),
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), False)])

    ed_key = ed25519.Ed25519PrivateKey.generate()
    files["ed25519.der"] = build(name([(NameOID.COMMON_NAME, "ed25519")]),
                                 name([(NameOID.COMMON_NAME, "ed25519")]),
                                 ed_key.public_key(), ed_key, 7, algorithm=None)

    # String types: BMPString, T61String, UTF-8 outside ASCII, IA5 e-mail,
    # GeneralizedTime (not after 2050).
    s_name = name([
        (NameOID.COUNTRY_NAME, "DE"),
        (NameOID.ORGANIZATION_NAME, "Grüße & Co", _ASN1Type.BMPString),
        (NameOID.ORGANIZATIONAL_UNIT_NAME, "Façade", _ASN1Type.T61String),
        (NameOID.LOCALITY_NAME, "Санкт-Петербург"),
        (NameOID.EMAIL_ADDRESS, "a@b.example"),
        (NameOID.COMMON_NAME, "strings ☃")])
    files["strings.der"] = build(s_name, ca_name, ec_key.public_key(), ca_key, 2**70 + 1,
                                 not_after=datetime.datetime(2061, 6, 1, 12, 30, 5,
                                                             tzinfo=datetime.timezone.utc))

    pq = {}
    for label, cls in (("mldsa44", mldsa.MLDSA44PrivateKey), ("mldsa65", mldsa.MLDSA65PrivateKey),
                       ("mldsa87", mldsa.MLDSA87PrivateKey)):
        k = cls.generate()
        pq[label] = k
        n = name([(NameOID.COMMON_NAME, label)])
        files[label + ".der"] = build(n, n, k.public_key(), k, 3, algorithm=None)
    # PQ leaf: ML-KEM-768 key certified by the ML-DSA-65 CA (KEM keys cannot self-sign).
    kem = mlkem.MLKEM768PrivateKey.generate()
    files["mlkem768-leaf.der"] = build(
        name([(NameOID.COMMON_NAME, "mlkem768")]), name([(NameOID.COMMON_NAME, "mldsa65")]),
        kem.public_key(), pq["mldsa65"], 4, algorithm=None, ext=[
            (x509.KeyUsage(digital_signature=False, content_commitment=False,
                           key_encipherment=True, data_encipherment=False, key_agreement=False,
                           key_cert_sign=False, crl_sign=False, encipher_only=False,
                           decipher_only=False), True)])

    files["rsa-pkcs8.der"] = pkcs8(ca_key)
    files["ec-pkcs8.der"] = pkcs8(ec_key)
    files["ed25519-pkcs8.der"] = pkcs8(ed_key)
    files["mldsa65-pkcs8.der"] = pkcs8(pq["mldsa65"])
    files["mlkem768-pkcs8.der"] = pkcs8(kem)
    files["mlkem768-spki.der"] = spki(kem.public_key())
    files["ec-pkcs8-enc.der"] = pkcs8(ec_key, b"secret")
    files["slhdsa-sha2-128s-pkcs8.der"] = openssl_key("SLH-DSA-SHA2-128s")

    files["csr.der"] = (x509.CertificateSigningRequestBuilder()
                        .subject_name(name([(NameOID.COMMON_NAME, "csr.example")]))
                        .add_extension(x509.SubjectAlternativeName([x509.DNSName("csr.example")]),
                                       critical=False)
                        .sign(ec_key, hashes.SHA256())
                        .public_bytes(ser.Encoding.DER))

    files["bundle.p12"] = pkcs12.serialize_key_and_certificates(
        b"bundle", ec_key, x509.load_der_x509_certificate(files["ec-leaf.der"]),
        [x509.load_der_x509_certificate(files["rsa-ca.der"])],
        ser.BestAvailableEncryption(b"secret"))

    for f, data in files.items():
        write(f, data)
    return files


# ---------------------------------------------------------------------------
# Gold
# ---------------------------------------------------------------------------

def children(der):
    """Generic (header+contents) TLVs inside the constructed TLV der."""
    (_, _, _, _, contents, _), _ = parser._parse(der, len(der))
    out, off = [], 0
    while off < len(contents):
        (_, _, _, header, c, trailer), nxt = parser._parse(contents, len(contents), off)
        out.append(header + c)
        off = nxt
    return out


def alg_oid(der):
    """OID of an AlgorithmIdentifier-headed SEQUENCE (SPKI, PrivateKeyInfo...).
    Generic, so OIDs asn1crypto has no key spec for (ML-DSA, ML-KEM) work too."""
    kids = children(der)
    alg = kids[1] if kids[0][0] == 2 else kids[0]  # skip a leading version INTEGER
    return core.ObjectIdentifier.load(children(alg)[0]).dotted


def attr_value(v):
    v = v.chosen if hasattr(v, "chosen") else v
    if isinstance(v, core.TeletexString):  # ISO 8859-1, as in tree()
        return lstr(v.contents.decode("latin-1"))
    return lstr(str(v.native))


def rdns(n):
    out = []
    for rdn in n.chosen:
        out.append("(" + " ".join("(%s %s)" % (lstr(atv["type"].dotted), attr_value(atv["value"]))
                                  for atv in rdn) + ")")
    return "(" + " ".join(out) + ")"


def cert_gold(data):
    c = ax509.Certificate.load(data)
    tbs = c["tbs_certificate"]
    tbs_der = tbs.dump()
    start = data.index(tbs_der)
    exts = " ".join("(%s %s)" % (lstr(e["extn_id"].dotted), "t" if e["critical"].native else "nil")
                    for e in (tbs["extensions"] or []))
    return ("(:kind :certificate :version %d :serial %d :signature-algorithm %s"
            " :issuer %s :subject %s :not-before %d :not-after %d :spki-algorithm %s"
            " :extensions (%s) :tbs (%d %d) :signature-length %d)") % (
        tbs["version"].native == "v3" and 2 or (0 if tbs["version"].native == "v1" else 1),
        tbs["serial_number"].native, lstr(c["signature_algorithm"]["algorithm"].dotted),
        rdns(tbs["issuer"]), rdns(tbs["subject"]),
        ut(tbs["validity"]["not_before"].native), ut(tbs["validity"]["not_after"].native),
        lstr(alg_oid(tbs["subject_public_key_info"].dump())),
        exts, start, start + len(tbs_der), len(c["signature_value"].contents) - 1)


def pkcs8_gold(data):
    kids = children(data)
    return "(:kind :pkcs8 :version %d :algorithm %s :private-key-length %d)" % (
        core.Integer.load(kids[0]).native, lstr(alg_oid(data)),
        len(core.OctetString.load(kids[2]).native))


def enc_pkcs8_gold(data):
    k = keys.EncryptedPrivateKeyInfo.load(data)
    return "(:kind :encrypted-pkcs8 :algorithm %s :encrypted-length %d)" % (
        lstr(k["encryption_algorithm"]["algorithm"].dotted), len(k["encrypted_data"].native))


def spki_gold(data):
    kids = children(data)
    return "(:kind :spki :algorithm %s :public-key-length %d)" % (
        lstr(alg_oid(data)), len(core.OctetBitString.load(kids[1]).contents) - 1)


def csr_gold(data):
    r = csr.CertificationRequest.load(data)
    info = r["certification_request_info"]
    return "(:kind :csr :version %d :subject %s :spki-algorithm %s :attributes (%s))" % (
        0 if info["version"].native == "v1" else 1, rdns(info["subject"]),
        lstr(alg_oid(info["subject_pk_info"].dump())),
        " ".join(lstr(a["type"].dotted) for a in info["attributes"]))


def p12_gold(data):
    # asn1crypto has no PFX class: read the outer shell by hand.
    pfx = core.Sequence.load(data)
    version = pfx[0].native
    auth = cms.ContentInfo.load(pfx[1].dump())
    return "(:kind :pkcs12 :version %d :auth-safe-content-type %s :has-mac %s)" % (
        version, lstr(auth["content_type"].dotted), "t" if len(pfx) > 2 else "nil")


GOLD_KIND = {
    "rsa-ca.der": cert_gold, "ec-leaf.der": cert_gold, "ed25519.der": cert_gold,
    "strings.der": cert_gold, "mldsa44.der": cert_gold, "mldsa65.der": cert_gold,
    "mldsa87.der": cert_gold, "mlkem768-leaf.der": cert_gold,
    "rsa-pkcs8.der": pkcs8_gold, "ec-pkcs8.der": pkcs8_gold, "ed25519-pkcs8.der": pkcs8_gold,
    "mldsa65-pkcs8.der": pkcs8_gold, "mlkem768-pkcs8.der": pkcs8_gold,
    "slhdsa-sha2-128s-pkcs8.der": pkcs8_gold, "ec-pkcs8-enc.der": enc_pkcs8_gold,
    "mlkem768-spki.der": spki_gold, "csr.der": csr_gold, "bundle.p12": p12_gold,
}


def is_der(data):
    """asn1crypto re-encodes the generic tree to the same bytes."""
    return core.load(data).dump(force=True) == data


def main():
    files = make_fixtures()
    with open(HERE / "gold.sexp", "w", encoding="utf-8") as g:
        g.write(";; Generated by gen-fixtures.py (asn1crypto %s). Do not edit.\n" %
                __import__("asn1crypto").__version__)
        for f, data in files.items():
            g.write("(:file %s :der %s :tree %s)\n" % (lstr(f), "t" if is_der(data) else "nil",
                                                       tree(data)[0]))

    roots = [d for _, _, d in pem.unarmor(open(certifi.where(), "rb").read(), multiple=True)]
    write("roots.der", b"".join(roots))
    with open(HERE / "x509-gold.sexp", "w", encoding="utf-8") as g:
        g.write(";; Generated by gen-fixtures.py (certifi %s). Do not edit.\n" % certifi.__version__)
        for f, data in files.items():
            g.write("(%s %s)\n" % (lstr(f), GOLD_KIND[f](data)))
        for i, data in enumerate(roots):
            g.write("(%s %s)\n" % (lstr("roots.der#%d" % i), cert_gold(data)))

    out = subprocess.run(["openssl", "list", "-signature-algorithms", "-kem-algorithms"],
                         check=True, capture_output=True, text=True).stdout
    version = subprocess.run(["openssl", "version"], check=True, capture_output=True,
                             text=True).stdout.strip()
    with open(HERE / "oids-gold.sexp", "w", encoding="utf-8") as g:
        g.write(";; Generated by gen-fixtures.py from `openssl list` (%s). Do not edit.\n" % version)
        seen = set()
        for m in re.finditer(r"\{ ([0-9.]+), ([^}]*) \}", out):
            oid, names = m.group(1), [n.strip() for n in m.group(2).split(",")]
            if oid in seen or not any(n.startswith(("ML-", "SLH-")) for n in names):
                continue
            seen.add(oid)
            g.write("(%s %s)\n" % (lstr(oid), " ".join(lstr(n) for n in names)))


if __name__ == "__main__":
    main()
