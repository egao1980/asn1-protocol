(in-package #:asn1-protocol/tests)

(defun enc (type value &rest args)
  (to-hex (encode-der (apply #'make-node type value args))))

(defun dec (hex-string &rest args)
  (apply #'decode-der (hex hex-string) args))

(defun dec-value (hex-string &rest args)
  (node-value (apply #'dec hex-string args)))

;;; ---------------------------------------------------------------------------
;;; X.690 vectors
;;; ---------------------------------------------------------------------------

(deftest-parametrize integer-vectors
    ((n hex-string)
     (0 "020100") (1 "020101") (127 "02017f") (128 "02020080") (256 "02020100")
     (-1 "0201ff") (-128 "020180") (-129 "0202ff7f")
     (#x0123456789abcdef0123456789abcdef "02100123456789abcdef0123456789abcdef"))
  (ok (string= (enc :integer n) hex-string))
  (ok (= (dec-value hex-string) n)))

(deftest bignum-round-trip
  (let ((n (- (expt 7 900))))
    (ok (= n (dec-value (enc :integer n))))))

(deftest-parametrize oid-vectors
    ((oid hex-string)
     ("1.2.840.113549" "06062a864886f70d")
     ("2.5.4.3" "0603550403")
     ("2.999.3" "0603883703")
     ("0.9.2342.19200300.100.1.25" "060a0992268993f22c640119")
     ("2.25.329800735698586629295641978511506172918" "06146983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776"))
  (ok (string= (enc :oid oid) hex-string))
  (ok (string= (dec-value hex-string) oid)))

(deftest primitive-vectors
  (testing "BOOLEAN / NULL"
    (ok (string= (enc :boolean t) "0101ff"))
    (ok (string= (enc :boolean nil) "010100"))
    (ok (eq (dec-value "0101ff") t))
    (ok (string= (enc :null nil) "0500")))
  (testing "BIT STRING"
    (ok (string= (enc :bit-string (make-bit-string #(#x6e #x5d #xc0) 6)) "0304066e5dc0"))
    (let ((bs (dec-value "0304066e5dc0")))
      (ok (= (bit-string-length bs) 18))
      (ok (= (bit-string-unused-bits bs) 6))
      (ok (= (bit-string-bit bs 1) 1))
      (ok (= (bit-string-bit bs 0) 0)))
    (ok (string= (enc :bit-string (make-bit-string #())) "030100")))
  (testing "OCTET STRING, long length"
    (let ((o (make-array 300 :element-type '(unsigned-byte 8) :initial-element 7)))
      (ok (string= (subseq (enc :octet-string o) 0 8) "0482012c"))
      (ok (equalp (dec-value (enc :octet-string o)) o))))
  (testing "strings"
    (ok (string= (enc :utf8-string "ж") "0c02d0b6"))
    (ok (string= (dec-value "0c02d0b6") "ж"))
    (ok (string= (enc :printable-string "Ab1") "1303416231"))
    (ok (string= (enc :bmp-string "Aж") "1e0400410436"))
    (ok (string= (dec-value "1e0400410436") "Aж"))
    (ok (string= (dec-value "1401e9") (string (code-char #xe9))))
    (ok (string= (enc :ia5-string "a@b") "1603614062"))
    (ok (string= (dec-value "1c0400010f00") (string (code-char #x10f00)))))
  (testing "times"
    (let ((t1 (components-time 2026 1 2 3 4 5)))
      (ok (string= (enc :utc-time t1) "170d3236303130323033303430355a"))
      (ok (= (dec-value "170d3236303130323033303430355a") t1))
      (ok (= (dec-value "170d3439313233313233353935395a")
             (components-time 2049 12 31 23 59 59)))
      (ok (= (dec-value "170d3530303130313030303030305a") (components-time 1950 1 1 0 0 0)))
      (ok (string= (enc :generalized-time (components-time 2061 6 1 12 30 5))
                   "180f32303631303630313132333030355a"))
      (ok (string= (to-hex (subseq (encode-der (make-node :generalized-time (+ t1 1/4))) 2))
                   (to-hex (map 'vector #'char-code "20260102030405.25Z"))))
      (ok (= (dec-value (enc :generalized-time (+ t1 1/4))) (+ t1 1/4)))
      (ok (= (dec-value (enc :generalized-time (components-time 1066 10 14 9 0 0)))
             (components-time 1066 10 14 9 0 0)))
      (multiple-value-bind (y mo d h mi s) (time-components t1)
        (ok (equal (list y mo d h mi s) '(2026 1 2 3 4 5)))))))

(deftest tagging-and-raw
  (testing "explicit / implicit context tags"
    (ok (string= (to-hex (encode-der (make-explicit 0 (make-node :integer 2)))) "a003020102"))
    (ok (string= (enc :integer 5 :class :context :tag 1) "810105"))
    (let ((n (dec "a003020102")))
      (ok (eq (node-class n) :context))
      (ok (node-constructed-p n))
      (ok (= (node-value (first (node-children n))) 2))))
  (testing "high tag numbers"
    (ok (string= (enc nil #(1) :class :private :tag 201) "df81490101"))
    (let ((n (dec (enc nil #(1) :class :private :tag 201))))
      (ok (eq (node-class n) :private))
      (ok (= (node-tag n) 201))
      (ok (equalp (node-value n) #(1)))))
  (testing "unknown universal tag kept raw and re-encoded"
    (let ((n (dec "190361 6263" )))
      (ok (null (node-type n)))
      (ok (string= (to-hex (encode-der n)) "1903616263")))))

(deftest set-of-der-order
  (let* ((a (make-node :octet-string #(2)))
         (b (make-node :octet-string #(1 9)))
         (c (make-node :integer 1))
         (set (make-node :set (list a b))))
    (ok (string= (to-hex (encode-der set)) "310704010204020109"))
    (testing "SET with distinct tags sorts by tag"
      (ok (string= (to-hex (encode-der (make-node :set (list a c)))) "3106020101040102")))
    (testing "unsorted SET OF is a DER violation, fine in BER"
      (ok (signals (dec "310704020109040102") 'asn1-der-violation))
      (ok (= 2 (length (node-children (dec "310704020109040102" :mode :ber))))))))

(deftest node-der-is-exact
  (let* ((input (hex "3009 0201 05 a004 0c02 6869"))
         (node (decode-der input)))
    (ok (equalp (node-der node) input))
    (ok (equalp (node-der (second (node-children node))) (hex "a0040c026869")))
    (ok (= (node-offset (second (node-children node))) 5))
    (ok (node= node (decode-der (encode-der node))))))

;;; ---------------------------------------------------------------------------
;;; Strict DER, BER leniency, restarts
;;; ---------------------------------------------------------------------------

(deftest-parametrize der-violations
    ((hex-string why) :ids ("long-length" "indefinite" "integer-zero-pad" "integer-ff-pad"
                            "boolean-01" "bit-padding" "utc-no-seconds" "gen-trailing-zero"
                            "gen-comma" "constructed-octets" "length-leading-zero"
                            "utc-offset")
     ("02810105" "long form for a short length")
     ("3080020105 0000" "indefinite length")
     ("02020005" "integer padded with 00")
     ("0202ff85" "integer padded with ff")
     ("010101" "BOOLEAN 01")
     ("030201ff" "padding bit set")
     ("170b323630313032303330345a" "UTCTime without seconds")
     ("18123230323630313032303330343035 2e35305a" "fraction ends in 0")
     ("18113230323630313032303330343035 2c355a" "comma")
     ("2480 0402 6162 0401 63 0000" "constructed OCTET STRING")
     ("0482 0005 6162636465" "length octets with a leading zero")
     ("1711 3236 3031 3032 3033 3034 3035 2b30 3130 30" "offset"))
  (declare (ignorable why))
  (ok (signals (dec hex-string) 'asn1-der-violation))
  (ok (nodep (dec hex-string :mode :ber)))
  (testing "CONTINUE accepts the encoding"
    (ok (nodep (handler-bind ((asn1-der-violation #'continue))
                 (dec hex-string))))))

(deftest ber-values
  (ok (equalp (dec-value "2480 0402 6162 0401 63 0000" :mode :ber) (hex "616263")))
  (ok (string= (dec-value "2c80 0c01 61 0c02 6263 0000" :mode :ber) "abc"))
  (ok (= (dec-value "02020005" :mode :ber) 5))
  (ok (= (dec-value "1711 3236 3031 3032 3033 3034 3035 2b30 3130 30" :mode :ber)
         (- (components-time 2026 1 2 3 4 5) 3600)))
  (let ((n (dec "3080 0201 05 3080 0101 ff 0000 0000" :mode :ber)))
    (ok (= 2 (length (node-children n))))
    (testing "re-encoding BER yields DER"
      (ok (string= (to-hex (encode-der n)) "300802010530030101ff")))))

(deftest ber-nested-constructed-strings
  (testing "OCTET STRING, two levels, indefinite"
    (ok (equalp (dec-value "2480 2480 0401aa 0000 0401bb 0000" :mode :ber) (hex "aabb"))))
  (testing "OCTET STRING, two levels, definite"
    (ok (equalp (dec-value "2408 2403 0401aa 0401bb" :mode :ber) (hex "aabb"))))
  (testing "OCTET STRING, three levels"
    (ok (equalp (dec-value "2480 2480 2480 0401aa 0000 0000 0401bb 0000" :mode :ber)
                (hex "aabb"))))
  (testing "BIT STRING, two levels"
    (let ((bs (dec-value "2380 2380 030200aa 0000 030204b0 0000" :mode :ber)))
      (ok (equalp (bit-string-octets bs) (hex "aab0")))
      (ok (= (bit-string-unused-bits bs) 4))))
  (testing "UTF8String, two levels"
    (ok (string= (dec-value "2c80 2c80 0c0161 0000 0c026263 0000" :mode :ber) "abc")))
  (testing "a nested segment with another tag is refused"
    (ok (signals (dec "2480 2480 0c0161 0000 0000" :mode :ber) 'asn1-parse-error)))
  (testing "DER still refuses the constructed form"
    (ok (signals (dec "2480 2480 0401aa 0000 0000") 'asn1-der-violation))))

(deftest-parametrize restricted-charsets
    ((hex-string) :ids ("printable-star" "ia5-ff" "numeric-letter" "visible-control")
     ("13022a41")
     ("1602ff00")
     ("120141")
     ("1a0109"))
  (ok (signals (dec hex-string) 'asn1-parse-error))
  (ok (signals (dec hex-string :mode :ber) 'asn1-parse-error))
  (testing "not a DER violation: CONTINUE does not accept it"
    (ok (signals (handler-bind ((asn1-der-violation #'continue))
                   (dec hex-string))
                 'asn1-parse-error))))

(deftest-parametrize malformed
    ((hex-string class) :ids ("empty" "truncated-length" "truncated-content" "eoc-at-top"
                              "bool-len" "null-len" "oid-open" "oid-80" "bit-unused-8"
                              "bad-utf8" "bad-month" "local-time" "trailing" "len-ff"
                              "long-len-9" "prim-sequence" "constructed-int" "bmp-odd"
                              "tag-80" "short-tag-long-form" "indefinite-unterminated")
     ("" 'asn1-truncated)
     ("0482" 'asn1-truncated)
     ("040501" 'asn1-truncated)
     ("0000" 'asn1-parse-error)
     ("01020101" 'asn1-parse-error)
     ("050100" 'asn1-parse-error)
     ("06022a86" 'asn1-parse-error)
     ("0603802a03" 'asn1-parse-error)
     ("030208ff" 'asn1-parse-error)
     ("0c02c0af" 'asn1-parse-error)
     ("170d3236313330323033303430355a" 'asn1-parse-error)
     ("170c323630313032303330343035" 'asn1-parse-error)
     ("05000000" 'asn1-parse-error)
     ("04ff" 'asn1-parse-error)
     ("0489010000000000000000" 'asn1-parse-error)
     ("1000" 'asn1-parse-error)
     ("2203020101" 'asn1-parse-error)
     ("1e0100" 'asn1-parse-error)
     ("1f8001 00" 'asn1-parse-error)
     ("1f0500" 'asn1-parse-error)
     ("3080020105" 'asn1-truncated))
  (ok (signals (dec hex-string :mode :ber) class)))

(deftest parse-error-slots
  (handler-case (progn (dec "3006 0201 05 0c01 ff") (fail "no error"))
    (asn1-parse-error (c)
      (ok (= (asn1-parse-error-offset c) 7))
      (ok (equal (asn1-parse-error-path c) '(1)))
      (ok (search "UTF8String" (princ-to-string c))))))

(deftest trailing-and-decode-all
  (ok (signals (dec "0500 0500") 'asn1-parse-error))
  (multiple-value-bind (node next) (dec "0500 0500" :allow-trailing t)
    (ok (nodep node))
    (ok (= next 2)))
  (ok (= 3 (length (decode-all (hex "0500 020101 0500"))))))

(deftest decode-all-is-linear
  (let ((v (make-array 400000 :element-type '(unsigned-byte 8))))
    (loop for i from 0 below 400000 by 2 do (setf (aref v i) 5))
    (let* ((t0 (get-internal-real-time))
           (nodes (decode-all v))
           (seconds (/ (- (get-internal-real-time) t0) internal-time-units-per-second)))
      (ok (= 200000 (length nodes)))
      (ok (< seconds 1) (format nil "200,000 NULLs in ~,3f s" seconds))))
  (testing "the error path names the top-level index"
    (handler-case (progn (decode-all (hex "0500 0500 0501")) (fail "no error"))
      (asn1-parse-error (c)
        (ok (equal (asn1-parse-error-path c) '(2)))))))

;;; ---------------------------------------------------------------------------
;;; Limits
;;; ---------------------------------------------------------------------------

(defun nested (depth)
  "DEPTH nested SEQUENCEs around NULL."
  (let ((node (make-node :null nil)))
    (dotimes (i depth node)
      (setf node (make-node :sequence (list node))))))

(deftest limits
  (let ((deep (encode-der (nested 70))))
    (testing "depth"
      (ok (signals (decode-der deep) 'asn1-limit-exceeded))
      (ok (nodep (let ((*max-depth* 100)) (decode-der deep))))
      (handler-case (decode-der deep)
        (asn1-limit-exceeded (c)
          (ok (eq (asn1-limit-exceeded-limit c) '*max-depth*))
          (ok (= (asn1-limit-exceeded-maximum c) 64))))
      (ok (nodep (handler-bind ((asn1-limit-exceeded #'continue))
                   (decode-der deep)))))
    (testing "elements"
      (let ((many (encode-der (make-node :sequence
                                         (loop repeat 50 collect (make-node :null nil))))))
        (ok (signals (let ((*max-elements* 10)) (decode-der many)) 'asn1-limit-exceeded))
        (ok (nodep (let ((*max-elements* 51)) (decode-der many))))))
    (testing "input length"
      (ok (signals (let ((*max-input-length* 10)) (decode-der deep)) 'asn1-limit-exceeded))
      (ok (nodep (let ((*max-input-length* nil) (*max-depth* nil)) (decode-der deep)))))
    (testing "a huge claimed length allocates nothing"
      (ok (signals (dec "0488 7fffffffffffffff 00") 'asn1-truncated)))))

;;; ---------------------------------------------------------------------------
;;; Encoder errors and the OID registry
;;; ---------------------------------------------------------------------------

(deftest encode-errors
  (ok (signals (encode-der (make-node :printable-string "a@b")) 'asn1-encode-error))
  (ok (signals (encode-der (make-node :integer "5")) 'asn1-encode-error))
  (ok (signals (encode-der (make-node :utc-time (components-time 2050 1 1 0 0 0))) 'asn1-encode-error))
  (ok (signals (encode-der (make-node :generalized-time (+ (components-time 2050 1 1 0 0 0) 1/3)))
               'asn1-encode-error))
  (ok (signals (encode-der (make-node :bmp-string (string (code-char #x1f600)))) 'asn1-encode-error))
  (ok (signals (encode-der (make-node :bit-string (make-bit-string #(1) 1))) 'asn1-encode-error))
  (ok (signals (encode-der (make-node :oid "3.1")) 'asn1-encode-error))
  (ok (signals (encode-der (make-node :oid "1.40")) 'asn1-encode-error)))

(deftest oid-registry
  (ok (eq (oid-name "1.2.840.113549.1.1.11") :sha256-with-rsa-encryption))
  (ok (eq (oid-name "2.16.840.1.101.3.4.3.18") :ml-dsa-65))
  (ok (eq (oid-name "2.16.840.1.101.3.4.4.2") :ml-kem-768))
  (ok (string= (oid-from-name :slh-dsa-shake-256f) "2.16.840.1.101.3.4.3.31"))
  (ok (string= (oid-from-name :cn) "2.5.4.3"))
  (ok (eq (oid-name "2.5.4.3") :common-name))
  (ok (string= (oid-from-name "1.2.3") "1.2.3"))
  (ok (string= (enc :oid :ed25519) "06032b6570"))
  (ok (signals (oid-from-name :no-such-algorithm) 'asn1-unknown-oid-name))
  (ok (string= (handler-bind ((asn1-unknown-oid-name (lambda (c) (use-value "1.2.3.4" c))))
                 (oid-from-name :no-such-algorithm))
               "1.2.3.4"))
  (ok (oid-string-p "2.999"))
  (ng (oid-string-p "1..2"))
  (ng (oid-string-p "1"))
  (ng (oid-string-p "0.40")))

(deftest oid-string-strict
  (ok (oid-string-p "1.0.3"))
  (ok (oid-string-p "2.999.0"))
  (ok (not (oid-string-p (format nil "1.~c.3" (code-char #x0662)))))
  (ok (not (oid-string-p (format nil "1.2.~c" (code-char #xff13)))))
  (ok (not (oid-string-p "1.02.3")))
  (ok (not (oid-string-p "01.2")))
  (ok (not (oid-string-p "1.2.00")))
  (ok (signals (encode-der (make-node :oid "1.02.3")) 'asn1-encode-error)))
