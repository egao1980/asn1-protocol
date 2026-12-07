(in-package #:asn1-protocol/tests)

;;; Mutated real inputs must only ever signal ASN1-ERROR: no type-error, no
;;; index error, no foreign condition, no hang (per-example deadline). Uses
;;; rove/property: a failure prints the seed and a shrunk mutation list.

(defparameter *fuzz-corpus*
  '(("rsa-ca.der" asn1-pkix:certificate)
    ("ec-leaf.der" asn1-pkix:certificate)
    ("ed25519.der" asn1-pkix:certificate)
    ("strings.der" asn1-pkix:certificate)
    ("mldsa44.der" asn1-pkix:certificate)
    ("mlkem768-leaf.der" asn1-pkix:certificate)
    ("ec-pkcs8.der" asn1-pkix:private-key-info)
    ("ec-pkcs8-enc.der" asn1-pkix:encrypted-private-key-info)
    ("csr.der" asn1-pkix:certification-request)
    ("bundle.p12" asn1-pkix:pfx)))

(defparameter *fuzz-inputs*
  (mapcar (lambda (entry) (cons (read-octets (first entry)) (second entry))) *fuzz-corpus*))

(defun mutate (octets mutations)
  "Apply MUTATIONS, each (kind position byte), to a copy of OCTETS."
  (let ((v (make-array (length octets) :element-type '(unsigned-byte 8)
                                       :adjustable t :fill-pointer (length octets)
                                       :initial-contents octets)))
    (loop for (kind position byte) in mutations
          for n = (length v)
          for i = (if (plusp n) (mod position n) 0)
          do (case kind
               (0 (when (plusp n) (setf (aref v i) byte)))
               (1 (when (plusp n) (setf (aref v i) (logxor (aref v i) (ash 1 (mod byte 8))))))
               (2 (vector-push-extend 0 v)
                  (replace v v :start1 (1+ i) :start2 i :end2 n)
                  (setf (aref v i) byte))
               (3 (when (plusp n)
                    (replace v v :start1 i :start2 (1+ i))
                    (decf (fill-pointer v))))
               (4 (setf (fill-pointer v) i))))
    (coerce v '(simple-array (unsigned-byte 8) (*)))))

(defparameter *extension-types*
  '((:subject-alt-name . asn1-pkix:general-names)
    (:basic-constraints . asn1-pkix:basic-constraints)
    (:key-usage . asn1-pkix:key-usage)
    (:extended-key-usage . asn1-pkix:extended-key-usage)
    (:authority-key-identifier . asn1-pkix:authority-key-identifier)
    (:subject-key-identifier . asn1-pkix:subject-key-identifier)))

(defun decode-extensions (certificate mode)
  "Decode the known extension values of a decoded CERTIFICATE (IMPLICIT tags,
CHOICE and named bits get mutated input too)."
  (dolist (e (getf (captured-value (getf certificate :tbs-certificate)) :extensions))
    (let ((type (cdr (assoc (oid-name (getf e :extn-id)) *extension-types*))))
      (when type
        (handler-case (decode-asn1 type (getf e :extn-value) :mode mode)
          (asn1-error () nil))))))

(defun only-asn1-errors (octets type)
  "Decode OCTETS generically and as TYPE, in both modes. True when every
failure was an ASN1-ERROR; any other condition escapes to the property."
  (dolist (mode '(:der :ber) t)
    (handler-case (decode-der octets :mode mode)
      (asn1-error () nil))
    (handler-case (let ((value (decode-asn1 type octets :mode mode)))
                    (when (eq type 'asn1-pkix:certificate)
                      (decode-extensions value mode)))
      (asn1-error () nil))))

(defun mutation-generator ()
  (rove/property:gen-list
   (rove/property:gen-tuple (rove/property:gen-integer :min 0 :max 4)
                            (rove/property:gen-integer :min 0 :max 100000)
                            (rove/property:gen-integer :min 0 :max 255))
   :min-length 1 :max-length 6))

(defparameter *fuzz-examples* 4000)

(deftest fuzz-mutated-fixtures
  (rove/property:for-all ((index (rove/property:gen-integer :min 0 :max (1- (length *fuzz-inputs*))))
                          (mutations (mutation-generator)))
    :seed 20261207 :examples *fuzz-examples* :deadline 5
    (destructuring-bind (octets . type) (nth index *fuzz-inputs*)
      (only-asn1-errors (mutate octets mutations) type))))

(deftest fuzz-fresh-seed
  ;; A new seed each run; a failure prints it for replay with :seed.
  (rove/property:for-all ((index (rove/property:gen-integer :min 0 :max (1- (length *fuzz-inputs*))))
                          (mutations (mutation-generator)))
    :examples 1000 :deadline 5
    (destructuring-bind (octets . type) (nth index *fuzz-inputs*)
      (only-asn1-errors (mutate octets mutations) type))))

(deftest fuzz-random-bytes
  (rove/property:for-all ((bytes (rove/property:gen-list (rove/property:gen-integer :min 0 :max 255)
                                                         :max-length 64)))
    :seed 7 :examples 3000 :deadline 5
    (only-asn1-errors (coerce bytes '(simple-array (unsigned-byte 8) (*)))
                      'asn1-pkix:certificate)))

(deftest fuzz-unmutated-corpus-decodes
  (dolist (input *fuzz-inputs*)
    (ok (decode-asn1 (cdr input) (car input)))))
