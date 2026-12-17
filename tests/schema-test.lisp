(in-package #:asn1-protocol/tests)

;;; RFC-style toy module: every DSL form once.

(define-asn1-type test-record
  (:sequence (version (:explicit 0 :integer) :default 0)
             (id :integer)
             (label :utf8-string :optional t)
             (flags (:named-bits read write execute) :optional t)
             (when (:implicit 1 :generalized-time) :optional t)
             (tags (:set-of :printable-string))
             (body test-body)))

(define-asn1-type test-body
  (:choice (text :utf8-string)
           (number :integer)
           (blob (:implicit 2 :octet-string))))

(define-asn1-type test-wrapper
  (:sequence (inner (:captured test-record))
             (packed (:octet-string-containing test-body))))

(define-asn1-type test-set
  (:set (b :octet-string)
        (a :integer)))

(defparameter *record*
  (list :version 0 :id 7 :label "hi" :flags '(:read :execute)
        :when (components-time 2026 3 4 5 6 7) :tags '("b" "a") :body '(:number 42)))

(deftest schema-round-trip
  (let* ((der (encode-asn1 'test-record *record*))
         (back (decode-asn1 'test-record der)))
    (testing "DEFAULT left out, set sorted"
      (ok (= (aref der 2) #x02))          ; first element is id, version omitted
      (ok (equal (getf back :tags) '("a" "b"))))
    (ok (= (getf back :version) 0))
    (ok (= (getf back :id) 7))
    (ok (string= (getf back :label) "hi"))
    (ok (equal (getf back :flags) '(:read :execute)))
    (ok (= (getf back :when) (components-time 2026 3 4 5 6 7)))
    (ok (equal (getf back :body) '(:number 42)))
    (ok (equalp (encode-asn1 'test-record back) der))
    (testing "absent OPTIONAL fields stay out of the plist"
      (let ((v (decode-asn1 'test-record
                            (encode-asn1 'test-record '(:id 1 :tags () :body (:text "x"))))))
        (ok (equal v '(:version 0 :id 1 :tags () :body (:text "x"))))))
    (testing "version 2 is written"
      (let ((v (decode-asn1 'test-record
                            (encode-asn1 'test-record '(:version 2 :id 1 :tags () :body (:blob #(1)))))))
        (ok (= (getf v :version) 2))
        (ok (equalp (second (getf v :body)) #(1)))))))

(deftest captured-and-containing
  (let* ((value (list :inner *record* :packed '(:text "inside")))
         (der (encode-asn1 'test-wrapper value))
         (back (decode-asn1 'test-wrapper der))
         (inner (getf back :inner)))
    (ok (captured-p inner))
    (ok (equalp (captured-der inner) (encode-asn1 'test-record *record*)))
    (ok (= (getf (captured-value inner) :id) 7))
    (ok (equal (getf back :packed) '(:text "inside")))
    (ok (equalp (encode-asn1 'test-wrapper back) der))))

(deftest node-to-value-counts-per-call
  (let ((node (decode-der (hex "0403020105"))))
    (testing "inner elements are counted per call, not over the process"
      (let ((*max-elements* 5))
        (ok (every (lambda (v) (eql v 5))
                   (loop repeat 50
                         collect (node-to-value '(:octet-string-containing :integer) node))))))
    (testing "the limit still holds inside one call"
      (let ((many (decode-der (encode-der
                               (make-node :octet-string
                                          (encode-der
                                           (make-node :sequence
                                                      (loop repeat 10
                                                            collect (make-node :null nil)))))))))
        (ok (signals (let ((*max-elements* 5))
                       (node-to-value '(:octet-string-containing (:sequence-of :null)) many))
                     'asn1-limit-exceeded))))))

(deftest set-and-node-to-value
  (let ((der (encode-asn1 'test-set '(:b #(9) :a 1))))
    (ok (string= (to-hex der) "3106020101040109"))
    (ok (equalp (decode-asn1 'test-set der) '(:b #(9) :a 1)))
    (testing "BER order is read in BER mode only"
      (ok (signals (decode-asn1 'test-set (hex "3106040109020101")) 'asn1-der-violation))
      (ok (equalp (decode-asn1 'test-set (hex "3106040109020101") :mode :ber) '(:b #(9) :a 1)))))
  (let ((node (decode-der (encode-asn1 'test-body '(:text "x")))))
    (ok (equal (node-to-value 'test-body node) '(:text "x")))
    (ok (node= (value-to-node '(:sequence-of :integer) '(1 2))
               (make-node :sequence (list (make-node :integer 1) (make-node :integer 2)))))))

(deftest schema-errors
  (testing "mismatch carries the field path"
    (handler-case (progn (decode-asn1 'test-record (encode-asn1 '(:sequence (id :utf8-string))
                                                                '(:id "x")))
                         (fail "no error"))
      (asn1-schema-mismatch (c)
        (ok (equal (asn1-parse-error-path c) '(:id)))
        (ok (= (asn1-parse-error-offset c) 2)))))
  (testing "USE-VALUE supplies a field"
    (let ((v (handler-bind ((asn1-schema-mismatch (lambda (c) (use-value 99 c))))
               (decode-asn1 '(:sequence (id :integer) (name :utf8-string))
                            (encode-asn1 '(:sequence (id :integer)) '(:id 1))))))
      (ok (equal v '(:id 1 :name 99)))))
  (testing "DEFAULT value encoded is a DER violation"
    (ok (signals (decode-asn1 '(:sequence (v :integer :default 0)) (hex "3003020100"))
                 'asn1-der-violation)))
  (testing "named bits with trailing zeros"
    (ok (signals (decode-asn1 '(:named-bits a b c) (hex "03020080")) 'asn1-der-violation))
    (ok (string= (to-hex (encode-asn1 '(:named-bits a b c) '(:a))) "03020780")))
  (testing "extra elements"
    (ok (signals (decode-asn1 '(:sequence (a :integer)) (hex "3006020101020102"))
                 'asn1-schema-mismatch)))
  (testing "encode errors name the path"
    (handler-case (progn (encode-asn1 'test-record '(:id 1 :tags ("@") :body (:number 1)))
                         (fail "no error"))
      (asn1-encode-error (c)
        (ok (equal (asn1-encode-error-path c) '(:tags 0))))))
  (ok (signals (encode-asn1 'test-record '(:tags () :body (:number 1))) 'asn1-encode-error))
  (ok (signals (encode-asn1 'test-record '(:id 1 :tags () :body (:number 1) :bogus 1))
               'asn1-encode-error))
  (ok (signals (encode-asn1 'test-body '(:nope 1)) 'asn1-encode-error))
  (testing "unknown type: ASN1-UNKNOWN-TYPE + USE-VALUE"
    (ok (signals (decode-asn1 'no-such-asn1-type (hex "0500")) 'asn1-unknown-type))
    (ok (null (handler-bind ((asn1-unknown-type (lambda (c) (use-value :null c))))
                (decode-asn1 'no-such-asn1-type (hex "0500"))))))
  (testing "bad specs fail at macroexpansion"
    (ok (signals (macroexpand-1 '(define-asn1-type bad (:sequence (x :no-such-type)))) 'error))))
