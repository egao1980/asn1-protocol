(in-package #:asn1-protocol)

;;; Every failure on untrusted input is an ASN1-ERROR. Decoders never let a
;;; foreign condition (type-error, encoding-error, ...) escape: the fuzz test
;;; holds them to it.

(define-condition asn1-error (error)
  ((cause :initarg :cause :initform nil :reader asn1-error-cause))
  (:documentation "Root of every asn1-protocol condition."))

(defun %path-string (path)
  (format nil "~{~a~^/~}" path))

(define-condition asn1-parse-error (asn1-error)
  ((offset :initarg :offset :initform nil :reader asn1-parse-error-offset
           :documentation "Octet offset in the input where the problem starts.")
   (path :initarg :path :initform nil :reader asn1-parse-error-path
         :documentation "Child indices (generic decode) or field names (schema
decode) from the top element down to the failing one.")
   (reason :initarg :reason :initform nil :reader asn1-parse-error-reason))
  (:report (lambda (c s)
             (format s "ASN.1 parse error~@[ at offset ~d~]~@[ (~a)~]: ~a"
                     (asn1-parse-error-offset c)
                     (let ((p (asn1-parse-error-path c)))
                       (and p (%path-string p)))
                     (asn1-parse-error-reason c))))
  (:documentation "Malformed input."))

(define-condition asn1-truncated (asn1-parse-error) ()
  (:documentation "The input ends inside an element."))

(define-condition asn1-der-violation (asn1-parse-error) ()
  (:documentation "Valid BER that DER forbids (non-minimal length or integer,
indefinite length, unsorted SET OF, ...). Signalled with a CONTINUE restart
that accepts the encoding and goes on as BER would."))

(define-condition asn1-schema-mismatch (asn1-parse-error)
  ((expected :initarg :expected :initform nil :reader asn1-schema-mismatch-expected))
  (:documentation "Well-formed ASN.1 that does not fit the schema. Signalled
with a USE-VALUE restart that supplies the field value."))

(define-condition asn1-limit-exceeded (asn1-error)
  ((limit :initarg :limit :reader asn1-limit-exceeded-limit
          :documentation "The special variable that holds the limit.")
   (value :initarg :value :reader asn1-limit-exceeded-value)
   (maximum :initarg :maximum :reader asn1-limit-exceeded-maximum)
   (offset :initarg :offset :initform nil :reader asn1-limit-exceeded-offset))
  (:report (lambda (c s)
             (format s "ASN.1 limit ~s exceeded: ~d > ~d~@[ at offset ~d~]"
                     (asn1-limit-exceeded-limit c) (asn1-limit-exceeded-value c)
                     (asn1-limit-exceeded-maximum c) (asn1-limit-exceeded-offset c))))
  (:documentation "Input larger, deeper or with more elements than the limits
allow. Signalled with a CONTINUE restart that ignores the limit this once."))

(define-condition asn1-encode-error (asn1-error)
  ((value :initarg :value :initform nil :reader asn1-encode-error-value)
   (type :initarg :type :initform nil :reader asn1-encode-error-type)
   (path :initarg :path :initform nil :reader asn1-encode-error-path)
   (reason :initarg :reason :initform nil :reader asn1-encode-error-reason))
  (:report (lambda (c s)
             (format s "ASN.1 encode error~@[ for ~s~]~@[ (~a)~]: ~a: ~s"
                     (asn1-encode-error-type c)
                     (let ((p (asn1-encode-error-path c)))
                       (and p (%path-string p)))
                     (asn1-encode-error-reason c) (asn1-encode-error-value c))))
  (:documentation "A Lisp value that cannot be encoded as the requested type."))

(define-condition asn1-unknown-oid-name (asn1-error)
  ((name :initarg :name :reader asn1-unknown-oid-name-name))
  (:report (lambda (c s)
             (format s "No OID registered under the name ~s" (asn1-unknown-oid-name-name c))))
  (:documentation "OID-FROM-NAME got a name the registry does not know.
Signalled with a USE-VALUE restart that supplies the dotted OID."))

(define-condition asn1-unknown-type (asn1-error)
  ((name :initarg :name :reader asn1-unknown-type-name))
  (:report (lambda (c s)
             (format s "No ASN.1 type defined under the name ~s" (asn1-unknown-type-name c))))
  (:documentation "A schema names a type no DEFINE-ASN1-TYPE defined.
Signalled with a USE-VALUE restart that supplies a type spec."))
