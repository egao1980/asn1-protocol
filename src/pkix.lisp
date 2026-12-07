(defpackage #:asn1-protocol/pkix
  (:use #:cl)
  (:nicknames #:asn1-pkix)
  (:import-from #:asn1-protocol #:define-asn1-type)
  (:export
   ;; RFC 5280
   #:certificate #:tbs-certificate #:algorithm-identifier #:name #:rdn-sequence
   #:relative-distinguished-name #:attribute-type-and-value #:validity #:x509-time
   #:subject-public-key-info #:extensions #:extension #:basic-constraints
   #:key-usage #:extended-key-usage #:general-name #:general-names #:other-name
   #:authority-key-identifier #:subject-key-identifier #:attribute
   ;; RFC 5958 / 8018 / 5915 / 8017
   #:one-asymmetric-key #:private-key-info #:encrypted-private-key-info
   #:pbes2-params #:pbkdf2-params #:ec-private-key #:rsa-public-key #:rsa-private-key
   ;; RFC 2986
   #:certification-request #:certification-request-info
   ;; RFC 5652 / 7292
   #:content-info #:digest-info #:pfx #:mac-data #:authenticated-safe
   #:safe-contents #:safe-bag #:cert-bag #:encrypted-data
   #:encrypted-content-info))

(in-package #:asn1-protocol/pkix)

;;; X.509 (RFC 5280), PKCS #8 (RFC 5958), PKCS #10 (RFC 2986), PKCS #12
;;; (RFC 7292) and their parts, written down as ASN.1 schemas. Open types
;;; (ANY DEFINED BY) stay nodes: read them with ASN1:NODE-TO-VALUE once the
;;; OID says what they hold.

;;; RFC 5280 4.1

(define-asn1-type algorithm-identifier
  (:sequence (algorithm :oid)
             (parameters :any :optional t)))

(define-asn1-type attribute-type-and-value
  (:sequence (type :oid)
             (value :any)))

(define-asn1-type relative-distinguished-name (:set-of attribute-type-and-value))
(define-asn1-type rdn-sequence (:sequence-of relative-distinguished-name))
(define-asn1-type name (:choice (rdn-sequence rdn-sequence)))

(define-asn1-type x509-time
  (:choice (utc-time :utc-time)
           (generalized-time :generalized-time)))

(define-asn1-type validity
  (:sequence (not-before x509-time)
             (not-after x509-time)))

(define-asn1-type subject-public-key-info
  (:sequence (algorithm algorithm-identifier)
             (subject-public-key :bit-string)))

(define-asn1-type extension
  (:sequence (extn-id :oid)
             (critical :boolean :default nil)
             (extn-value :octet-string)))

(define-asn1-type extensions (:sequence-of extension))

(define-asn1-type tbs-certificate
  (:sequence (version (:explicit 0 :integer) :default 0)
             (serial-number :integer)
             (signature algorithm-identifier)
             (issuer name)
             (validity validity)
             (subject name)
             (subject-public-key-info subject-public-key-info)
             (issuer-unique-id (:implicit 1 :bit-string) :optional t)
             (subject-unique-id (:implicit 2 :bit-string) :optional t)
             (extensions (:explicit 3 extensions) :optional t)))

(define-asn1-type certificate
  (:sequence (tbs-certificate (:captured tbs-certificate))
             (signature-algorithm algorithm-identifier)
             (signature-value :bit-string))
  "TBS-CERTIFICATE is captured: its CAPTURED-DER is what the signature covers.")

;;; RFC 5280 4.2.1 extension values (the contents of EXTN-VALUE)

(define-asn1-type other-name
  (:sequence (type-id :oid)
             (value (:explicit 0 :any))))

(define-asn1-type general-name
  (:choice (other-name (:implicit 0 other-name))
           (rfc822-name (:implicit 1 :ia5-string))
           (dns-name (:implicit 2 :ia5-string))
           (x400-address (:implicit 3 :any))
           (directory-name (:explicit 4 name))
           (edi-party-name (:implicit 5 :any))
           (uniform-resource-identifier (:implicit 6 :ia5-string))
           (ip-address (:implicit 7 :octet-string))
           (registered-id (:implicit 8 :oid))))

(define-asn1-type general-names (:sequence-of general-name))

(define-asn1-type basic-constraints
  (:sequence (ca :boolean :default nil)
             (path-len-constraint :integer :optional t)))

(define-asn1-type key-usage
  (:named-bits digital-signature non-repudiation key-encipherment data-encipherment
               key-agreement key-cert-sign crl-sign encipher-only decipher-only))

(define-asn1-type extended-key-usage (:sequence-of :oid))

(define-asn1-type subject-key-identifier :octet-string)

(define-asn1-type authority-key-identifier
  (:sequence (key-identifier (:implicit 0 :octet-string) :optional t)
             (authority-cert-issuer (:implicit 1 general-names) :optional t)
             (authority-cert-serial-number (:implicit 2 :integer) :optional t)))

;;; PKCS #8 / RFC 5958

(define-asn1-type attribute
  (:sequence (type :oid)
             (values (:set-of :any))))

(define-asn1-type one-asymmetric-key
  (:sequence (version :integer)
             (private-key-algorithm algorithm-identifier)
             (private-key :octet-string)
             (attributes (:implicit 0 (:set-of attribute)) :optional t)
             (public-key (:implicit 1 :bit-string) :optional t))
  "RFC 5958 OneAsymmetricKey; version 0 is PKCS #8 PrivateKeyInfo.")

(define-asn1-type private-key-info one-asymmetric-key)

(define-asn1-type encrypted-private-key-info
  (:sequence (encryption-algorithm algorithm-identifier)
             (encrypted-data :octet-string)))

(define-asn1-type pbkdf2-params
  (:sequence (salt :any)                ; CHOICE { specified OCTET STRING, otherSource AlgorithmIdentifier }
             (iteration-count :integer)
             (key-length :integer :optional t)
             (prf algorithm-identifier :optional t)))

(define-asn1-type pbes2-params
  (:sequence (key-derivation-func algorithm-identifier)
             (encryption-scheme algorithm-identifier)))

(define-asn1-type ec-private-key
  (:sequence (version :integer)
             (private-key :octet-string)
             (parameters (:explicit 0 :any) :optional t)
             (public-key (:explicit 1 :bit-string) :optional t))
  "RFC 5915 ECPrivateKey.")

(define-asn1-type rsa-public-key
  (:sequence (modulus :integer)
             (public-exponent :integer)))

(define-asn1-type rsa-private-key
  (:sequence (version :integer)
             (modulus :integer)
             (public-exponent :integer)
             (private-exponent :integer)
             (prime1 :integer)
             (prime2 :integer)
             (exponent1 :integer)
             (exponent2 :integer)
             (coefficient :integer)
             (other-prime-infos :any :optional t))
  "RFC 8017 A.1.2 RSAPrivateKey.")

;;; PKCS #10 / RFC 2986

(define-asn1-type certification-request-info
  (:sequence (version :integer)
             (subject name)
             (subject-pk-info subject-public-key-info)
             (attributes (:implicit 0 (:set-of attribute)))))

(define-asn1-type certification-request
  (:sequence (certification-request-info (:captured certification-request-info))
             (signature-algorithm algorithm-identifier)
             (signature :bit-string)))

;;; CMS (RFC 5652) and PKCS #12 (RFC 7292)

(define-asn1-type content-info
  (:sequence (content-type :oid)
             (content (:explicit 0 :any) :optional t)))

(define-asn1-type encrypted-content-info
  (:sequence (content-type :oid)
             (content-encryption-algorithm algorithm-identifier)
             (encrypted-content (:implicit 0 :octet-string) :optional t)))

(define-asn1-type encrypted-data
  (:sequence (version :integer)
             (encrypted-content-info encrypted-content-info)
             (unprotected-attrs (:implicit 1 (:set-of attribute)) :optional t)))

(define-asn1-type digest-info
  (:sequence (digest-algorithm algorithm-identifier)
             (digest :octet-string)))

(define-asn1-type mac-data
  (:sequence (mac digest-info)
             (mac-salt :octet-string)
             (iterations :integer :default 1)))

(define-asn1-type pfx
  (:sequence (version :integer)
             (auth-safe content-info)
             (mac-data mac-data :optional t))
  "PKCS #12 PFX. For password integrity AUTH-SAFE holds :data: an OCTET STRING
whose contents are an AUTHENTICATED-SAFE.")

(define-asn1-type authenticated-safe (:sequence-of content-info))

(define-asn1-type safe-bag
  (:sequence (bag-id :oid)
             (bag-value (:explicit 0 :any))
             (bag-attributes (:set-of attribute) :optional t)))

(define-asn1-type safe-contents (:sequence-of safe-bag))

(define-asn1-type cert-bag
  (:sequence (cert-id :oid)
             (cert-value (:explicit 0 :any))))
