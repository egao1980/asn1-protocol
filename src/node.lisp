(in-package #:asn1-protocol)

;;; ---------------------------------------------------------------------------
;;; Limits (bind around a decode call)
;;; ---------------------------------------------------------------------------

(defvar *max-input-length* (* 16 1024 1024)
  "Largest input, in octets, a decode call accepts. NIL: no limit.")

(defvar *max-depth* 64
  "Deepest nesting of constructed elements a decode call accepts. NIL: no limit.")

(defvar *max-elements* 200000
  "Most elements (TLVs) one decode call reads. NIL: no limit.")

;;; ---------------------------------------------------------------------------
;;; Universal types
;;; ---------------------------------------------------------------------------

(defparameter +universal-types+
  '((1 . :boolean) (2 . :integer) (3 . :bit-string) (4 . :octet-string)
    (5 . :null) (6 . :oid) (10 . :enumerated) (12 . :utf8-string)
    (16 . :sequence) (17 . :set) (18 . :numeric-string) (19 . :printable-string)
    (20 . :t61-string) (22 . :ia5-string) (23 . :utc-time)
    (24 . :generalized-time) (26 . :visible-string) (28 . :universal-string)
    (30 . :bmp-string))
  "Universal tag numbers with a decoded Lisp value. Other universal tags read as
raw octets.")

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defun universal-type (tag)
  "Keyword for universal TAG, or NIL when the tag is read as raw octets."
  (cdr (assoc tag +universal-types+)))

(defun universal-tag (type)
  "Universal tag number of TYPE (a keyword from UNIVERSAL-TYPE)."
  (or (car (rassoc type +universal-types+))
      (error 'asn1-encode-error :type type :reason "not a universal ASN.1 type")))

(defparameter +string-types+
  '(:utf8-string :numeric-string :printable-string :t61-string :ia5-string
    :visible-string :universal-string :bmp-string))

(defparameter +constructed-types+ '(:sequence :set))

;;; ---------------------------------------------------------------------------
;;; Values
;;; ---------------------------------------------------------------------------

(defstruct (bit-string (:constructor %make-bit-string (octets unused-bits)))
  "BIT STRING: OCTETS with UNUSED-BITS (0-7) padding bits in the last octet."
  (octets (make-array 0 :element-type '(unsigned-byte 8)) :type octets)
  (unused-bits 0 :type (integer 0 7)))

(defun make-bit-string (octets &optional (unused-bits 0))
  (check-type unused-bits (integer 0 7))
  (%make-bit-string (coerce octets 'octets) unused-bits))

(defun bit-string-length (bs)
  "Number of bits."
  (- (* 8 (length (bit-string-octets bs))) (bit-string-unused-bits bs)))

(defun bit-string-bit (bs index)
  "Bit INDEX (0 = most significant bit of the first octet) as 0 or 1."
  (if (< -1 index (bit-string-length bs))
      (ldb (byte 1 (- 7 (mod index 8))) (aref (bit-string-octets bs) (floor index 8)))
      0))

(defmethod print-object ((bs bit-string) stream)
  (print-unreadable-object (bs stream :type t)
    (format stream "~d bits" (bit-string-length bs))))

(defstruct (captured (:constructor make-captured (value der)))
  "A schema value together with the exact DER it was decoded from (schema
type (:captured type)). Signatures are checked over CAPTURED-DER."
  value
  (der nil :type (or null octets)))

;;; ---------------------------------------------------------------------------
;;; Nodes
;;; ---------------------------------------------------------------------------

(defstruct (node (:constructor %make-node) (:predicate nodep) (:copier nil))
  "One TLV. CLASS is :universal :application :context or :private; TAG the tag
number; TYPE the universal type that decides how VALUE maps to content octets
(NIL: VALUE is raw content octets, or the child list when constructed).
Parsed nodes keep SOURCE with START/END so NODE-DER returns the exact bytes."
  (class :universal :type (member :universal :application :context :private))
  (tag 0 :type (integer 0))
  (type nil :type symbol)
  (constructed nil :type boolean)
  (value nil)
  (source nil :type (or null octets))
  (start 0 :type fixnum)
  (content-start 0 :type fixnum)
  (end 0 :type fixnum))

(defun node-constructed-p (node) (node-constructed node))

(defun node-children (node)
  "Child nodes of a constructed NODE (NIL for a primitive one)."
  (and (node-constructed node) (node-value node)))

(defun node-offset (node)
  "Offset of NODE's first octet in the input it was parsed from."
  (node-start node))

(defun make-node (type value &key (class :universal) tag (constructed nil constructed-p))
  "A new node. TYPE is a universal type keyword or NIL (raw).
  (make-node :integer 5)                             ; INTEGER 5
  (make-node :sequence (list a b))                   ; SEQUENCE { a, b }
  (make-node :octet-string o :class :context :tag 1) ; [1] IMPLICIT OCTET STRING
  (make-node nil octets :class :private :tag 9)      ; raw primitive [PRIVATE 9]
With CLASS :universal TAG defaults to TYPE's tag."
  (let ((tag (or tag
                 (if (eq class :universal)
                     (universal-tag type)
                     (error 'asn1-encode-error :type type :value value
                                               :reason "a non-universal node needs :tag")))))
    (%make-node :class class :tag tag :type type :value value
                :constructed (if constructed-p
                                 (and constructed t)
                                 (or (and (member type +constructed-types+) t)
                                     (and (null type) (listp value)))))))

(defun make-explicit (tag node &key (class :context))
  "[CLASS TAG] EXPLICIT wrapper around NODE."
  (%make-node :class class :tag tag :type nil :constructed t :value (list node)))

(defmethod print-object ((n node) stream)
  (print-unreadable-object (n stream :type t)
    (format stream "~(~a~) ~d~@[ ~(~a~)~]~:[~; constructed~]"
            (node-class n) (node-tag n) (node-type n) (node-constructed n))))

;;; ---------------------------------------------------------------------------
;;; Time (universal time, UTC; GeneralizedTime fractions as rationals)
;;; ---------------------------------------------------------------------------

(defun %days-from-civil (y m d)
  ;; Proleptic Gregorian day count from 1970-01-01 (H. Hinnant's algorithm),
  ;; so years before 1900 work where ENCODE-UNIVERSAL-TIME need not.
  (let* ((y (if (<= m 2) (1- y) y))
         (era (floor y 400))
         (yoe (- y (* era 400)))
         (doy (+ (floor (+ (* 153 (+ m (if (> m 2) -3 9))) 2) 5) (1- d)))
         (doe (+ (* yoe 365) (floor yoe 4) (- (floor yoe 100)) doy)))
    (+ (* era 146097) doe -719468)))

(defun %civil-from-days (z)
  (let* ((z (+ z 719468))
         (era (floor z 146097))
         (doe (- z (* era 146097)))
         (yoe (floor (- doe (floor doe 1460) (- (floor doe 36524)) (floor doe 146096)) 365))
         (y (+ yoe (* era 400)))
         (doy (- doe (- (+ (* 365 yoe) (floor yoe 4)) (floor yoe 100))))
         (mp (floor (+ (* 5 doy) 2) 153))
         (d (1+ (- doy (floor (+ (* 153 mp) 2) 5))))
         (m (if (< mp 10) (+ mp 3) (- mp 9))))
    (values (if (<= m 2) (1+ y) y) m d)))

(defconstant +unix-epoch-ut+ 2208988800)

(defun components-time (year month day hour minute second &optional (fraction 0))
  "Universal time (UTC) for the components; FRACTION is a rational in [0,1)."
  (+ (* 86400 (%days-from-civil year month day)) +unix-epoch-ut+
     (* 3600 hour) (* 60 minute) second fraction))

(defun time-components (time)
  "Year, month, day, hour, minute, second and fraction (rational) of universal TIME."
  (multiple-value-bind (whole fraction) (floor time)
    (multiple-value-bind (days secs) (floor (- whole +unix-epoch-ut+) 86400)
      (multiple-value-bind (y m d) (%civil-from-days days)
        (multiple-value-bind (hour rest) (floor secs 3600)
          (multiple-value-bind (minute second) (floor rest 60)
            (values y m d hour minute second fraction)))))))
