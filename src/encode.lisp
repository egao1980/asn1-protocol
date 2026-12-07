(in-package #:asn1-protocol)

;;; DER writer (X.690 section 10/11): definite minimal lengths, minimal
;;; integers, sorted SET / SET OF, canonical times.

(defvar *encode-path* nil "Reversed schema path while building nodes from values.")

(defun %encode-fail (type value control &rest args)
  (error 'asn1-encode-error :type type :value value :path (reverse *encode-path*)
                            :reason (apply #'format nil control args)))

(defun %buffer ()
  (make-array 64 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))

(defun %emit (buffer &rest bytes)
  (dolist (b bytes) (vector-push-extend b buffer)))

(defun %emit-octets (buffer octets)
  (loop for b across octets do (vector-push-extend b buffer)))

(defun %integer-octets (n)
  "Minimal two's complement octets of integer N."
  (let* ((len (1+ (floor (integer-length n) 8)))
         (out (make-array len :element-type '(unsigned-byte 8))))
    (loop for i from 0 below len
          do (setf (aref out (- len 1 i)) (ldb (byte 8 (* 8 i)) n)))
    out))

(defun %base128 (buffer n)
  (let ((groups (loop for x = n then (ash x -7)
                      collect (logand x #x7f)
                      while (> x #x7f))))
    (loop for (g . more) on (reverse groups)
          do (%emit buffer (if more (logior g #x80) g)))))

(defun %oid-octets (oid)
  (let ((dotted (if (symbolp oid) (oid-from-name oid) oid)))
    (unless (oid-string-p dotted)
      (%encode-fail :oid oid "not a dotted OID"))
    (let ((arcs (%oid-arcs dotted))
          (out (%buffer)))
      (%base128 out (+ (* 40 (first arcs)) (second arcs)))
      (dolist (a (cddr arcs)) (%base128 out a))
      (coerce out 'octets))))

(defun %ascii-octets (type string predicate)
  (let ((out (make-array (length string) :element-type '(unsigned-byte 8))))
    (loop for ch across string
          for i from 0
          for code = (char-code ch)
          do (unless (and (< code 256) (funcall predicate code))
               (%encode-fail type string "character ~s not allowed" ch))
             (setf (aref out i) code))
    out))

(defun %string-octets (type value)
  (unless (stringp value)
    (%encode-fail type value "not a string"))
  (ecase type
    (:utf8-string
     (when (some (lambda (ch) (<= #xd800 (char-code ch) #xdfff)) value)
       (%encode-fail type value "surrogate code point"))
     (encoding-protocol:encode value :encoding :utf-8))
    (:printable-string (%ascii-octets type value #'%printable-char-p))
    (:numeric-string (%ascii-octets type value (lambda (b) (or (= b 32) (<= 48 b 57)))))
    (:ia5-string (%ascii-octets type value (lambda (b) (< b 128))))
    (:visible-string (%ascii-octets type value (lambda (b) (<= 32 b 126))))
    (:t61-string (%ascii-octets type value (constantly t)))
    (:bmp-string
     (when (some (lambda (ch) (let ((c (char-code ch))) (or (> c #xffff) (<= #xd800 c #xdfff))))
                 value)
       (%encode-fail type value "character outside the BMP"))
     (encoding-protocol:encode value :encoding :ucs-2be))
    (:universal-string
     (when (some (lambda (ch) (<= #xd800 (char-code ch) #xdfff)) value)
       (%encode-fail type value "surrogate code point"))
     (encoding-protocol:encode value :encoding :utf-32be))))

(defun %fraction-digits (type time fraction)
  ;; FRACTION in [0,1) as decimal digits without trailing zeros. Only
  ;; terminating decimals (denominator 2^a 5^b) have an exact DER form.
  (let ((den (denominator fraction)) (k 0))
    (loop while (zerop (mod den 2)) do (setf den (/ den 2)))
    (loop while (zerop (mod den 5)) do (setf den (/ den 5)))
    (unless (= den 1)
      (%encode-fail type time "fraction of a second is not a finite decimal"))
    (loop until (integerp (* fraction (expt 10 k))) do (incf k))
    (format nil "~v,'0d" k (* fraction (expt 10 k)))))

(defun %time-octets (type time)
  (unless (rationalp time)
    (%encode-fail type time "not a universal time"))
  (multiple-value-bind (y mo d h mi s fraction) (time-components time)
    (let ((text
            (ecase type
              (:utc-time
               (unless (<= 1950 y 2049)
                 (%encode-fail type time "UTCTime year ~d outside 1950-2049" y))
               (unless (zerop fraction)
                 (%encode-fail type time "UTCTime has no fraction of a second"))
               (format nil "~2,'0d~2,'0d~2,'0d~2,'0d~2,'0d~2,'0dZ" (mod y 100) mo d h mi s))
              (:generalized-time
               (unless (<= 0 y 9999)
                 (%encode-fail type time "GeneralizedTime year ~d outside 0-9999" y))
               (format nil "~4,'0d~2,'0d~2,'0d~2,'0d~2,'0d~2,'0d~@[.~a~]Z" y mo d h mi s
                       (and (plusp fraction) (%fraction-digits type time fraction)))))))
      (map 'octets #'char-code text))))

(defun %as-octet-vector (type value)
  (if (and (vectorp value) (every (lambda (b) (typep b '(unsigned-byte 8))) value))
      (coerce value 'octets)
      (%encode-fail type value "not an octet vector")))

(defun %primitive-octets (type value)
  "Content octets of a primitive universal TYPE holding VALUE."
  (case type
    (:boolean (make-array 1 :element-type '(unsigned-byte 8) :initial-element (if value #xff 0)))
    ((:integer :enumerated)
     (unless (integerp value) (%encode-fail type value "not an integer"))
     (%integer-octets value))
    (:bit-string
     (let ((bs (if (bit-string-p value) value (make-bit-string (%as-octet-vector type value)))))
       (let ((o (bit-string-octets bs)) (u (bit-string-unused-bits bs)))
         (when (and (plusp u) (or (zerop (length o))
                                  (plusp (ldb (byte u 0) (aref o (1- (length o)))))))
           (%encode-fail type value "unused bits must be zero padding of a non-empty string"))
         (let ((out (make-array (1+ (length o)) :element-type '(unsigned-byte 8))))
           (setf (aref out 0) u)
           (replace out o :start1 1)
           out))))
    (:octet-string (%as-octet-vector type value))
    (:null
     (when value (%encode-fail type value "NULL takes no value"))
     (make-array 0 :element-type '(unsigned-byte 8)))
    (:oid (%oid-octets value))
    ((:utc-time :generalized-time) (%time-octets type value))
    (t (if (member type +string-types+)
           (%string-octets type value)
           (%encode-fail type value "no encoder for this type")))))

(defun %emit-header (buffer class tag constructed length)
  (let ((b0 (logior (ash (position class #(:universal :application :context :private)) 6)
                    (if constructed #x20 0))))
    (if (< tag 31)
        (%emit buffer (logior b0 tag))
        (progn (%emit buffer (logior b0 31)) (%base128 buffer tag))))
  (if (< length #x80)
      (%emit buffer length)
      (let ((lo (%integer-octets length)))
        ;; %integer-octets adds a sign octet when the top bit is set.
        (when (and (> (length lo) 1) (zerop (aref lo 0)))
          (setf lo (subseq lo 1)))
        (%emit buffer (logior #x80 (length lo)))
        (%emit-octets buffer lo))))

(defun %class-rank (class)
  (position class #(:universal :application :context :private)))

(defun %sort-set (children encodings)
  "DER order: distinct tags by (class, tag) (X.690 10.3); SET OF by encoding (11.6)."
  (let ((pairs (mapcar #'cons children encodings)))
    (mapcar #'cdr
            (if (= (length (remove-duplicates children
                                              :test (lambda (a b) (and (eq (node-class a) (node-class b))
                                                                       (= (node-tag a) (node-tag b))))))
                   (length children))
                (stable-sort pairs (lambda (a b)
                                     (let ((ra (%class-rank (node-class (car a))))
                                           (rb (%class-rank (node-class (car b)))))
                                       (or (< ra rb)
                                           (and (= ra rb) (< (node-tag (car a)) (node-tag (car b))))))))
                (stable-sort pairs (lambda (a b)
                                     (let ((x (cdr a)) (y (cdr b)))
                                       (%der-octets< (concatenate 'octets x y) 0 (length x)
                                                     (length x) (+ (length x) (length y))))))))))

(defun %node-octets (node)
  (let ((buffer (%buffer)))
    (%emit-node buffer node)
    (coerce buffer 'octets)))

(defun %emit-node (buffer node)
  (unless (nodep node)
    (%encode-fail nil node "not an ASN.1 node"))
  (let* ((type (node-type node))
         (constructed (or (node-constructed node) (and (member type +constructed-types+) t)))
         (content
           (cond (constructed
                  (unless (listp (node-value node))
                    (%encode-fail type (node-value node) "constructed node needs a child list"))
                  (let ((encodings (mapcar #'%node-octets (node-value node))))
                    (apply #'concatenate 'octets
                           (if (eq type :set)
                               (%sort-set (node-value node) encodings)
                               encodings))))
                 ((null type) (%as-octet-vector nil (node-value node)))
                 (t (%primitive-octets type (node-value node))))))
    (%emit-header buffer (node-class node) (node-tag node) constructed (length content))
    (%emit-octets buffer content)))

(defun encode-der (node)
  "DER octets of NODE (a tree from MAKE-NODE or DECODE-DER). Parsed nodes are
re-encoded from their values: DER input comes back byte for byte."
  (%node-octets node))

(defun node-der (node)
  "Exact encoded octets of NODE: the input bytes for a parsed node, else ENCODE-DER."
  (if (node-source node)
      (subseq (node-source node) (node-start node) (node-end node))
      (encode-der node)))

(defun node= (a b)
  "Same class, tag, type, construction and value, recursively."
  (and (nodep a) (nodep b)
       (eq (node-class a) (node-class b))
       (= (node-tag a) (node-tag b))
       (eq (node-type a) (node-type b))
       (eq (node-constructed a) (node-constructed b))
       (let ((x (node-value a)) (y (node-value b)))
         (if (node-constructed a)
             (and (= (length x) (length y)) (every #'node= x y))
             (%value= x y)))))

(defun %value= (x y)
  (cond ((and (bit-string-p x) (bit-string-p y))
         (and (= (bit-string-unused-bits x) (bit-string-unused-bits y))
              (equalp (bit-string-octets x) (bit-string-octets y))))
        ((and (stringp x) (stringp y)) (string= x y))
        ((and (numberp x) (numberp y)) (= x y))
        (t (equalp x y))))
