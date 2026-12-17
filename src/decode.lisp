(in-package #:asn1-protocol)

;;; X.690 BER / DER reader. Untrusted input: every length is checked against
;;; the remaining input before use, nothing is allocated from a claimed length,
;;; and every failure is an ASN1-ERROR.

(defvar *mode* :der
  "Current decode mode: :der (strict) or :ber (lenient reading).")
(defvar *input* nil)
(defvar *path* nil "Reversed path from the top element (child indices or field names).")
(defvar *elements* 0)

(defvar *string-segments* nil
  "True while reading the segments of a BER constructed string: a constructed
segment keeps its children so %STRING-SEGMENTS can walk them.")

(defun %fail (class offset control &rest args)
  (error class :offset offset :path (reverse *path*)
               :reason (apply #'format nil control args)))

(defun %der-check (ok offset control &rest args)
  "Unless OK, in DER mode, signal ASN1-DER-VIOLATION with a CONTINUE restart."
  (unless (or ok (eq *mode* :ber))
    (restart-case (apply #'%fail 'asn1-der-violation offset control args)
      (continue ()
        :report "Accept the BER encoding and go on"
        nil))))

(defun %check-limit (limit value maximum offset)
  (when (and maximum (> value maximum))
    (restart-case (error 'asn1-limit-exceeded :limit limit :value value
                                              :maximum maximum :offset offset)
      (continue ()
        :report "Ignore the limit this time"
        nil))))

(defun %as-octets (octets)
  (if (typep octets 'octets)
      octets
      (progn
        (check-type octets (vector (unsigned-byte 8)))
        (coerce octets 'octets))))

;;; ---------------------------------------------------------------------------
;;; Primitive contents
;;; ---------------------------------------------------------------------------

(defun %octets-unsigned (v s e)
  (declare (type octets v) (type fixnum s e))
  ;; Split in halves: O(n log n) on bignums where a byte loop is O(n^2).
  (if (<= (- e s) 8)
      (let ((acc 0))
        (loop for i from s below e do (setf acc (logior (ash acc 8) (aref v i))))
        acc)
      (let ((mid (+ s (floor (- e s) 2))))
        (logior (ash (%octets-unsigned v s mid) (* 8 (- e mid)))
                (%octets-unsigned v mid e)))))

(defun %parse-integer-contents (v s e)
  (when (= s e)
    (%fail 'asn1-parse-error s "empty INTEGER"))
  (when (> (- e s) 1)
    (let ((b0 (aref v s)) (b1 (aref v (1+ s))))
      (%der-check (not (or (and (= b0 0) (< b1 #x80))
                           (and (= b0 #xff) (>= b1 #x80))))
                  s "INTEGER not in minimal form")))
  (let ((u (%octets-unsigned v s e)))
    (if (logbitp 7 (aref v s))
        (- u (ash 1 (* 8 (- e s))))
        u)))

(defconstant +max-oid-arc-octets+ 64
  "Longest OID subidentifier read (64 octets = 448 bits; UUID arcs need 19).")

(defun %parse-oid-contents (v s e)
  (when (= s e)
    (%fail 'asn1-parse-error s "empty OBJECT IDENTIFIER"))
  (when (logbitp 7 (aref v (1- e)))
    (%fail 'asn1-parse-error (1- e) "OBJECT IDENTIFIER ends inside a subidentifier"))
  (with-output-to-string (out)
    (loop with i = s
          for first = t then nil
          while (< i e)
          do (let ((start i))
               (when (= (aref v i) #x80)
                 (%fail 'asn1-parse-error i "OBJECT IDENTIFIER subidentifier not minimal"))
               (loop while (logbitp 7 (aref v i)) do (incf i))
               (incf i)
               (when (> (- i start) +max-oid-arc-octets+)
                 (%fail 'asn1-parse-error start "OBJECT IDENTIFIER arc longer than ~d octets"
                        +max-oid-arc-octets+))
               (let ((arc (let ((acc 0))
                            (loop for j from start below i
                                  do (setf acc (logior (ash acc 7) (logand (aref v j) #x7f))))
                            acc)))
                 (if first
                     (multiple-value-bind (a b)
                         (cond ((< arc 40) (values 0 arc))
                               ((< arc 80) (values 1 (- arc 40)))
                               (t (values 2 (- arc 80))))
                       (format out "~d.~d" a b))
                     (format out ".~d" arc)))))))

(defun %printable-char-p (b)
  (or (<= 48 b 57) (<= 65 b 90) (<= 97 b 122)
      (member b '(32 39 40 41 43 44 45 46 47 58 61 63))))

(defun %bytes-string (v s e)
  ;; Code points equal octet values (ASCII subsets and ISO 8859-1).
  (let ((out (make-string (- e s))))
    (loop for i from s below e for j from 0 do (setf (char out j) (code-char (aref v i))))
    out))

(defun %check-charset (type v s e predicate)
  ;; The character set is part of the type, in BER as in DER.
  (loop for i from s below e
        unless (funcall predicate (aref v i))
          do (%fail 'asn1-parse-error i "octet ~d not allowed in ~(~a~)" (aref v i) type)))

(defun %transcode (v s e encoding)
  (handler-case (encoding-protocol:decode (subseq v s e) :encoding encoding)
    (encoding-protocol:encoding-error (c)
      (error 'asn1-parse-error :offset s :path (reverse *path*) :cause c
                               :reason (format nil "invalid ~a text: ~a" encoding c)))))

(defun %parse-string-contents (type v s e)
  (ecase type
    (:utf8-string
     (handler-case (encoding-protocol:decode-utf-8-strict v :start s :end e)
       (encoding-protocol:encoding-error (c)
         (error 'asn1-parse-error :offset s :path (reverse *path*) :cause c
                                  :reason (format nil "invalid UTF8String: ~a" c)))))
    (:printable-string
     (%check-charset type v s e #'%printable-char-p)
     (%bytes-string v s e))
    (:numeric-string
     (%check-charset type v s e (lambda (b) (or (= b 32) (<= 48 b 57))))
     (%bytes-string v s e))
    (:ia5-string
     (%check-charset type v s e (lambda (b) (< b 128)))
     (%bytes-string v s e))
    (:visible-string
     (%check-charset type v s e (lambda (b) (<= 32 b 126)))
     (%bytes-string v s e))
    (:t61-string
     ;; T.61 read as ISO 8859-1, as OpenSSL and most PKI code do.
     (%bytes-string v s e))
    (:bmp-string
     (unless (evenp (- e s))
       (%fail 'asn1-parse-error s "BMPString of odd length"))
     (loop for i from s below e by 2
           when (<= #xd8 (aref v i) #xdf)
             do (%fail 'asn1-parse-error i "surrogate in BMPString"))
     (%transcode v s e :ucs-2be))
    (:universal-string
     (unless (zerop (mod (- e s) 4))
       (%fail 'asn1-parse-error s "UniversalString length not a multiple of 4"))
     (loop for i from s below e by 4
           for cp = (%octets-unsigned v i (+ i 4))
           when (or (> cp #x10ffff) (<= #xd800 cp #xdfff))
             do (%fail 'asn1-parse-error i "invalid code point in UniversalString"))
     (%transcode v s e :utf-32be))))

(defun %digits (v s n)
  "Value of N ASCII digits at S, or NIL."
  (let ((acc 0))
    (loop for i from s below (+ s n)
          for b = (aref v i)
          do (if (<= 48 b 57)
                 (setf acc (+ (* acc 10) (- b 48)))
                 (return-from %digits nil)))
    acc))

(defun %days-in-month (y m)
  (case m
    ((4 6 9 11) 30)
    (2 (if (and (zerop (mod y 4)) (or (plusp (mod y 100)) (zerop (mod y 400)))) 29 28))
    (t 31)))

(defconstant +max-fraction-digits+ 64
  "Longest fraction of a second read from a GeneralizedTime.")

(defun %parse-time-contents (type v s e)
  "UTCTime / GeneralizedTime → universal time (rational with a fraction)."
  (let* ((len (- e s))
         (ylen (if (eq type :utc-time) 2 4))
         (bad (lambda (&optional (why "malformed"))
                (%fail 'asn1-parse-error s "~a ~(~a~)" why type))))
    (when (< len (+ ylen 6 1))
      (funcall bad))
    (let* ((year (or (%digits v s ylen) (funcall bad)))
           (year (if (eq type :utc-time) (if (< year 50) (+ 2000 year) (+ 1900 year)) year))
           (p (+ s ylen))
           (month (or (%digits v p 2) (funcall bad)))
           (day (or (%digits v (+ p 2) 2) (funcall bad)))
           (hour (or (%digits v (+ p 4) 2) (funcall bad)))
           (p (+ p 6))
           (minute 0) (second 0) (fraction 0) (offset 0)
           (seconds-p nil))
      ;; Minutes are optional only in GeneralizedTime (BER).
      (if (and (<= (+ p 2) e) (%digits v p 2))
          (setf minute (%digits v p 2) p (+ p 2))
          (progn (%der-check nil p "~(~a~) without minutes" type)
                 (when (eq type :utc-time) (funcall bad))))
      (when (and (<= (+ p 2) e) (%digits v p 2))
        (setf second (%digits v p 2) p (+ p 2) seconds-p t))
      (%der-check seconds-p p "~(~a~) without seconds" type)
      (when (and (eq type :generalized-time) (< p e) (member (aref v p) '(46 44)))
        (%der-check (= (aref v p) 46) p "comma before the fraction")
        (let ((start (incf p)))
          (loop while (and (< p e) (<= 48 (aref v p) 57)) do (incf p))
          (when (= p start) (funcall bad "empty fraction in"))
          (when (> (- p start) +max-fraction-digits+) (funcall bad "fraction too long in"))
          (%der-check (/= (aref v (1- p)) 48) (1- p) "fraction with a trailing zero")
          (setf fraction (/ (%octets-digits v start p) (expt 10 (- p start))))))
      (cond ((and (< p e) (= (aref v p) 90)) (incf p))            ; Z
            ((and (< p e) (member (aref v p) '(43 45)) (= (+ p 5) e)) ; +hhmm / -hhmm
             (%der-check nil p "~(~a~) with a time zone offset" type)
             (let ((oh (or (%digits v (1+ p) 2) (funcall bad)))
                   (om (or (%digits v (+ p 3) 2) (funcall bad))))
               (when (or (> oh 23) (> om 59)) (funcall bad "bad offset in"))
               (setf offset (* (if (= (aref v p) 43) 1 -1) (+ (* 3600 oh) (* 60 om)))
                     p e)))
            (t (funcall bad "no Z (local time) in")))
      (unless (= p e) (funcall bad "trailing octets in"))
      (unless (and (<= 1 month 12) (<= 1 day (%days-in-month year month))
                   (<= hour 23) (<= minute 59) (<= second 59))
        (funcall bad "out-of-range field in"))
      (- (components-time year month day hour minute second fraction) offset))))

(defun %octets-digits (v s e)
  (let ((acc 0))
    (loop for i from s below e do (setf acc (+ (* acc 10) (- (aref v i) 48))))
    acc))

(defun parse-primitive (type v s e)
  "Lisp value of TYPE's content octets V[S,E)."
  (declare (type octets v) (type fixnum s e))
  (case type
    (:boolean
     (unless (= (- e s) 1)
       (%fail 'asn1-parse-error s "BOOLEAN of length ~d" (- e s)))
     (%der-check (member (aref v s) '(0 #xff)) s "BOOLEAN TRUE not encoded as FF")
     (/= (aref v s) 0))
    ((:integer :enumerated) (%parse-integer-contents v s e))
    (:bit-string
     (when (= s e) (%fail 'asn1-parse-error s "empty BIT STRING"))
     (let ((unused (aref v s)))
       (when (> unused 7)
         (%fail 'asn1-parse-error s "BIT STRING with ~d unused bits" unused))
       (when (and (= (- e s) 1) (plusp unused))
         (%fail 'asn1-parse-error s "empty BIT STRING with unused bits"))
       (when (plusp unused)
         (%der-check (zerop (ldb (byte unused 0) (aref v (1- e)))) (1- e)
                     "BIT STRING padding bits not zero"))
       (%make-bit-string (subseq v (1+ s) e) unused)))
    (:octet-string (subseq v s e))
    (:null
     (unless (= s e) (%fail 'asn1-parse-error s "NULL with contents"))
     nil)
    (:oid (%parse-oid-contents v s e))
    ((:utc-time :generalized-time) (%parse-time-contents type v s e))
    (t (if (member type +string-types+)
           (%parse-string-contents type v s e)
           (subseq v s e)))))

;;; ---------------------------------------------------------------------------
;;; TLV reader
;;; ---------------------------------------------------------------------------

(defun %read-header (v pos end)
  "Identifier and length at POS. Values: class tag constructed content-start
content-length (NIL = indefinite)."
  (declare (type octets v) (type fixnum pos end))
  (when (>= pos end)
    (%fail 'asn1-truncated pos "input ends before an identifier"))
  (let* ((b (aref v pos))
         (class (svref #(:universal :application :context :private) (ash b -6)))
         (constructed (logbitp 5 b))
         (tag (logand b 31))
         (p (1+ pos)))
    (when (= tag 31)
      (when (>= p end) (%fail 'asn1-truncated p "input ends inside a tag"))
      (when (= (aref v p) #x80)
        (%fail 'asn1-parse-error p "tag number not minimal"))
      (setf tag 0)
      (loop
        (when (>= p end) (%fail 'asn1-truncated p "input ends inside a tag"))
        (let ((x (aref v p)))
          (incf p)
          (setf tag (logior (ash tag 7) (logand x #x7f)))
          (when (> tag #x0fffffff)
            (%fail 'asn1-parse-error pos "tag number too large"))
          (unless (logbitp 7 x) (return))))
      (when (< tag 31)
        (%fail 'asn1-parse-error pos "tag ~d in the long form" tag)))
    (when (>= p end) (%fail 'asn1-truncated p "input ends before a length"))
    (let ((l (aref v p)))
      (incf p)
      (cond ((< l #x80)
             (values class tag constructed p l))
            ((= l #x80)
             (unless constructed
               (%fail 'asn1-parse-error (1- p) "indefinite length on a primitive element"))
             (%der-check nil (1- p) "indefinite length")
             (values class tag constructed p nil))
            ((= l #xff)
             (%fail 'asn1-parse-error (1- p) "reserved length octet FF"))
            (t
             (let ((n (logand l #x7f)))
               (when (> n 8)
                 (%fail 'asn1-parse-error (1- p) "length of ~d octets" n))
               (when (> (+ p n) end)
                 (%fail 'asn1-truncated p "input ends inside a length"))
               (let ((len (%octets-unsigned v p (+ p n))))
                 (%der-check (and (/= (aref v p) 0) (>= len #x80)) (1- p)
                             "length not in minimal form")
                 (values class tag constructed (+ p n) len))))))))

(defun %der-octets< (v a-start a-end b-start b-end)
  "X.690 11.6 order: compare as octet strings, the shorter padded with zeros."
  (loop for i from 0 below (max (- a-end a-start) (- b-end b-start))
        for x = (if (< (+ a-start i) a-end) (aref v (+ a-start i)) 0)
        for y = (if (< (+ b-start i) b-end) (aref v (+ b-start i)) 0)
        do (cond ((< x y) (return t))
                 ((> x y) (return nil)))
        finally (return nil)))

(defun %read-children (v p content-end end depth)
  "Children from P. CONTENT-END NIL: indefinite, up to end-of-contents.
Values: children and the position after the contents (after EOC)."
  (let ((children '()) (index 0))
    (loop
      (cond ((and content-end (>= p content-end))
             (return))
            ((and (null content-end) (< (1+ p) end)
                  (= (aref v p) 0) (= (aref v (1+ p)) 0))
             (incf p 2)
             (return))
            ((and (null content-end) (>= p end))
             (%fail 'asn1-truncated p "input ends before end-of-contents")))
      (let ((*path* (cons index *path*)))
        (multiple-value-bind (child next) (%read-tlv v p (or content-end end) depth)
          (push child children)
          (setf p next)
          (incf index))))
    (values (nreverse children) p)))

(defun %check-set-order (v children)
  ;; Only for children that share one identifier (SET OF): a SET of distinct
  ;; tags is ordered by tag, which the schema layer checks.
  (when (and (rest children)
             (let ((c0 (first children)))
               (every (lambda (c) (and (eq (node-class c) (node-class c0))
                                       (= (node-tag c) (node-tag c0))
                                       (eq (node-constructed c) (node-constructed c0))))
                      (rest children))))
    (loop for (a b) on children
          while b
          when (%der-octets< v (node-start b) (node-end b) (node-start a) (node-end a))
            do (%der-check nil (node-start b) "SET OF elements not in DER order")
               (return))))

(defun %string-segments (type v children)
  "Content octets of a BER constructed string (X.690 8.21.6 / 8.6.4)."
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
        (unused 0))
    (labels ((walk (nodes)
               (dolist (n nodes)
                 (unless (and (eq (node-class n) :universal)
                              (= (node-tag n) (universal-tag type)))
                   (%fail 'asn1-parse-error (node-start n)
                          "segment of a constructed ~(~a~) has another tag" type))
                 (if (node-constructed n)
                     (walk (node-value n))
                     (let ((s (node-content-start n)) (e (node-end n)))
                       (when (eq type :bit-string)
                         (when (= s e) (%fail 'asn1-parse-error s "empty BIT STRING segment"))
                         (when (plusp unused)
                           (%fail 'asn1-parse-error s "unused bits before the last segment"))
                         (setf unused (aref v s))
                         (incf s))
                       (loop for i from s below e do (vector-push-extend (aref v i) out)))))))
      (walk children))
    (let ((content (coerce out 'octets)))
      (if (eq type :bit-string)
          (let ((c (make-array (1+ (length content)) :element-type '(unsigned-byte 8))))
            (setf (aref c 0) unused)
            (replace c content :start1 1)
            c)
          content))))

(defun %read-tlv (v pos end depth)
  "Node at POS (content must end by END) and the position after it."
  (declare (type octets v) (type fixnum pos end depth))
  (multiple-value-bind (class tag constructed cs len) (%read-header v pos end)
    (when (and len (> (+ cs len) end))
      (%fail 'asn1-truncated cs "length ~d runs past the end of the input" len))
    (when (and (eq class :universal) (= tag 0))
      (%fail 'asn1-parse-error pos "end-of-contents outside an indefinite length"))
    (%check-limit '*max-elements* (incf *elements*) *max-elements* pos)
    (let ((type (and (eq class :universal) (universal-type tag))))
      (if constructed
          (progn
            (%check-limit '*max-depth* (1+ depth) *max-depth* pos)
            (when (and type (not (member type +constructed-types+))
                       (not (member type (list* :bit-string :octet-string +string-types+))))
              (%fail 'asn1-parse-error pos "~(~a~) must be primitive" type))
            (multiple-value-bind (children next)
                (let ((*string-segments* (and type (not (member type +constructed-types+)))))
                  (%read-children v cs (and len (+ cs len)) end (1+ depth)))
              (let ((node (%make-node :class class :tag tag :type type :constructed t
                                      :value children :source v :start pos
                                      :content-start cs :end next)))
                (cond ((eq type :set)
                       (unless (eq *mode* :ber) (%check-set-order v children)))
                      ((and type (not (member type +constructed-types+)))
                       (%der-check nil pos "constructed ~(~a~)" type)
                       ;; A segment of an outer constructed string stays constructed:
                       ;; the outer %STRING-SEGMENTS walks its children (X.690 8.21.6).
                       (unless *string-segments*
                         ;; BER constructed string: keep the joined value, mark primitive.
                         (let ((content (%string-segments type v children)))
                           (setf (node-value node) (parse-primitive type content 0 (length content))
                                 (node-constructed node) nil)))))
                (values node next))))
          (let ((ce (+ cs len)))
            (when (member type +constructed-types+)
              (%fail 'asn1-parse-error pos "~(~a~) must be constructed" type))
            (values (%make-node :class class :tag tag :type type :constructed nil
                                :value (if type
                                           (parse-primitive type v cs ce)
                                           (subseq v cs ce))
                                :source v :start pos :content-start cs :end ce)
                    ce))))))

;;; ---------------------------------------------------------------------------
;;; Entry points
;;; ---------------------------------------------------------------------------

(defun %check-mode (mode)
  (unless (member mode '(:der :ber))
    (error 'type-error :datum mode :expected-type '(member :der :ber))))

(defmacro %with-decode ((v octets start end mode) &body body)
  `(let* ((,v (%as-octets ,octets))
          (,end (or ,end (length ,v)))
          (*mode* ,mode)
          (*path* nil)
          (*elements* 0))
     (%check-mode ,mode)
     (assert (<= 0 ,start ,end (length ,v)) (,start ,end)
             "Bad bounds ~d..~d for ~d octets" ,start ,end (length ,v))
     (%check-limit '*max-input-length* (- ,end ,start) *max-input-length* ,start)
     ,@body))

(defun decode-der (octets &key (start 0) end (mode :der) allow-trailing)
  "Decode one element from OCTETS[START,END). Values: the node and the position
after it. MODE :der (default) is strict DER; :ber also reads indefinite lengths,
constructed strings and other BER forms. Octets after the element signal
ASN1-PARSE-ERROR unless ALLOW-TRAILING."
  (%with-decode (v octets start end mode)
    (multiple-value-bind (node next) (%read-tlv v start end 0)
      (when (and (< next end) (not allow-trailing))
        (%fail 'asn1-parse-error next "~d octets after the element" (- end next)))
      (values node next))))

(defun decode-ber (octets &rest args &key start end allow-trailing)
  "DECODE-DER in :ber mode."
  (declare (ignore start end allow-trailing))
  (apply #'decode-der octets :mode :ber args))

(defun decode-all (octets &key (start 0) end (mode :der))
  "Every element in OCTETS[START,END) (concatenated DER, e.g. a certificate
bundle) as a list. Limits count over the whole input."
  (%with-decode (v octets start end mode)
    (loop with p = start
          for index of-type fixnum from 0
          while (< p end)
          collect (let ((*path* (list index)))
                    (multiple-value-bind (node next) (%read-tlv v p end 0)
                      (setf p next)
                      node)))))
