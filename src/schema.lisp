(in-package #:asn1-protocol)

;;; Schema DSL: ASN.1 module text, written as Lisp data.
;;;
;;;   type := :boolean | :integer | :enumerated | :bit-string | :octet-string
;;;         | :null | :oid | :utf8-string | :printable-string | :ia5-string
;;;         | :t61-string | :bmp-string | :universal-string | :visible-string
;;;         | :numeric-string | :utc-time | :generalized-time
;;;         | :any                                ; any element, kept as a node
;;;         | name                                ; a DEFINE-ASN1-TYPE name
;;;         | (:sequence field*) | (:set field*)
;;;         | (:sequence-of type) | (:set-of type)
;;;         | (:choice (name type)*)
;;;         | (:explicit tag type [:class class]) | (:implicit tag type [:class class])
;;;         | (:named-bits name*)                 ; BIT STRING { name(0), ... }
;;;         | (:octet-string-containing type) | (:bit-string-containing type)
;;;         | (:captured type)                    ; value + exact DER
;;;   field := (name type [:optional t] [:default value])
;;;
;;; Decoded values: SEQUENCE / SET → plist keyed by field name keywords (absent
;;; OPTIONAL fields left out, absent DEFAULT fields filled in); SEQUENCE OF /
;;; SET OF → list; CHOICE → (alternative-keyword value); named bits → list of
;;; names; :any → node; universal types as in DECODE-DER.

(defvar *asn1-types* (make-hash-table :test 'eq))
(defvar *asn1-type-docs* (make-hash-table :test 'eq))

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defparameter +primitive-spec-types+
    '(:boolean :integer :enumerated :bit-string :octet-string :null :oid
      :utf8-string :printable-string :ia5-string :t61-string :bmp-string
      :universal-string :visible-string :numeric-string :utc-time :generalized-time))

  (defun %kw (symbol) (intern (symbol-name symbol) :keyword))

  (defun %spec-error (spec control &rest args)
    (error "Bad ASN.1 type spec ~s: ~?" spec control args))

  (defun %normalize-field (field)
    (unless (and (consp field) (symbolp (first field)) (consp (rest field)))
      (%spec-error field "a field is (name type &key optional default)"))
    (destructuring-bind (name type &key optional (default nil default-p)) field
      (list (%kw name) (%normalize-spec type) (and optional t) default-p default)))

  (defun %normalize-spec (spec)
    "Check SPEC and turn field and alternative names into keywords."
    (cond ((member spec +primitive-spec-types+) spec)
          ((member spec '(:any :sequence :set)) spec)
          ((and spec (symbolp spec) (not (keywordp spec))) spec)
          ((atom spec) (%spec-error spec "unknown type"))
          (t
           (destructuring-bind (head &rest args) spec
             (case head
               ((:sequence :set) (list* head (mapcar #'%normalize-field args)))
               ((:sequence-of :set-of :captured :octet-string-containing :bit-string-containing)
                (unless (= (length args) 1) (%spec-error spec "takes one type"))
                (list head (%normalize-spec (first args))))
               (:choice
                (list* :choice
                       (mapcar (lambda (alt)
                                 (unless (and (consp alt) (symbolp (first alt)) (= (length alt) 2))
                                   (%spec-error spec "an alternative is (name type)"))
                                 (list (%kw (first alt)) (%normalize-spec (second alt))))
                               args)))
               ((:explicit :implicit)
                (destructuring-bind (tag type &key (class :context)) args
                  (unless (and (typep tag '(integer 0))
                               (member class '(:context :application :private :universal)))
                    (%spec-error spec "bad tag or class"))
                  (list head tag (%normalize-spec type) :class class)))
               (:named-bits
                (unless (every #'symbolp args) (%spec-error spec "names must be symbols"))
                (list* :named-bits (mapcar (lambda (n) (and n (%kw n))) args)))
               (t (%spec-error spec "unknown head ~s" head))))))))

(defmacro define-asn1-type (name spec &optional documentation)
  "Define NAME as the ASN.1 type SPEC (see the schema grammar in schema.lisp).
  (define-asn1-type algorithm-identifier
    (:sequence (algorithm :oid)
               (parameters :any :optional t)))"
  (check-type name (and symbol (not keyword) (not null)))
  `(progn
     (setf (gethash ',name *asn1-types*) ',(%normalize-spec spec))
     ,@(when documentation `((setf (gethash ',name *asn1-type-docs*) ,documentation)))
     ',name))

(defun find-asn1-type (name)
  "Spec of the type NAME. Unknown: ASN1-UNKNOWN-TYPE with a USE-VALUE restart."
  (or (gethash name *asn1-types*)
      (restart-case (error 'asn1-unknown-type :name name)
        (use-value (spec)
          :report "Supply a type spec"
          (%normalize-spec spec)))))

(defun %resolve (spec)
  (loop while (and (symbolp spec) (not (keywordp spec)))
        do (setf spec (find-asn1-type spec)))
  spec)

;;; ---------------------------------------------------------------------------
;;; Tag matching (OPTIONAL fields and CHOICE)
;;; ---------------------------------------------------------------------------

(defun %spec-matches-p (spec node)
  (let ((spec (%resolve spec)))
    (flet ((universal (type)
             (and (eq (node-class node) :universal) (= (node-tag node) (universal-tag type)))))
      (cond ((eq spec :any) t)
            ((keywordp spec) (universal spec))
            (t (case (first spec)
                 ((:sequence :sequence-of) (universal :sequence))
                 ((:set :set-of) (universal :set))
                 (:choice (some (lambda (alt) (%spec-matches-p (second alt) node)) (rest spec)))
                 ((:explicit :implicit)
                  (and (eq (node-class node) (getf (cdddr spec) :class))
                       (= (node-tag node) (second spec))))
                 (:captured (%spec-matches-p (second spec) node))
                 ((:named-bits :bit-string-containing) (universal :bit-string))
                 (:octet-string-containing (universal :octet-string))))))))

;;; ---------------------------------------------------------------------------
;;; Decode: node → value
;;; ---------------------------------------------------------------------------

(defun %mismatch (node expected control &rest args)
  (error 'asn1-schema-mismatch :offset (and node (node-start node)) :path (reverse *path*)
                               :expected expected :reason (apply #'format nil control args)))

(defun %describe-node (node)
  (format nil "~(~a~) ~d~@[ (~(~a~))~]" (node-class node) (node-tag node) (node-type node)))

(defun %node-content (node)
  "Content octets of a primitive NODE: (values vector start end)."
  (cond ((node-source node) (values (node-source node) (node-content-start node) (node-end node)))
        ((typep (node-value node) 'octets)
         (values (node-value node) 0 (length (node-value node))))
        (t (let ((o (%primitive-octets (node-type node) (node-value node))))
             (values o 0 (length o))))))

(defun %as-type (type node)
  "Value of NODE read as universal TYPE whatever its tag (IMPLICIT tagging)."
  (cond ((eq (node-type node) type) (node-value node))
        ((member type +constructed-types+)
         (unless (node-constructed node)
           (%mismatch node type "expected a constructed ~(~a~), got ~a" type (%describe-node node)))
         (node-value node))
        ((node-constructed node)
         (%mismatch node type "expected a primitive ~(~a~), got ~a" type (%describe-node node)))
        (t (multiple-value-bind (v s e) (%node-content node)
             (parse-primitive type v s e)))))

(defun %children (node spec)
  (unless (node-constructed node)
    (%mismatch node spec "expected a constructed element, got ~a" (%describe-node node)))
  (node-value node))

(defun %check-tag (spec node)
  (unless (%spec-matches-p spec node)
    (%mismatch node spec "expected ~s, got ~a" spec (%describe-node node))))

(defun %decode-field (name spec node)
  (let ((*path* (cons name *path*)))
    (restart-case (%decode spec node t)
      (use-value (value)
        :report "Use a supplied value for this field"
        value))))

(defun %missing-field (node child name spec)
  (let ((*path* (cons name *path*)))
    (restart-case (if child
                      (%mismatch child spec "field ~(~a~) expected ~s, got ~a"
                                 name spec (%describe-node child))
                      (%mismatch node spec "missing field ~(~a~)" name))
      (use-value (value)
        :report "Use a supplied value for this field"
        value))))

(defun %decode-fields (head fields node)
  (let ((children (%children node head))
        (out '()))
    (if (eq head :sequence)
        (dolist (field fields)
          (destructuring-bind (name spec optional default-p default) field
            (let ((child (first children)))
              (cond ((and child (%spec-matches-p spec child))
                     (pop children)
                     (let ((value (%decode-field name spec child)))
                       (when default-p
                         (%der-check (not (equalp value default)) (node-start child)
                                     "DEFAULT value of ~(~a~) encoded" name))
                       (push name out) (push value out)))
                    (default-p (push name out) (push default out))
                    (optional)
                    (t (push name out) (push (%missing-field node child name spec) out))))))
        ;; SET: any order in BER; DER wants tag order, checked by re-sorting.
        (let ((remaining children))
          (dolist (field fields)
            (destructuring-bind (name spec optional default-p default) field
              (let ((child (find-if (lambda (c) (%spec-matches-p spec c)) remaining)))
                (cond (child
                       (setf remaining (remove child remaining))
                       (push name out) (push (%decode-field name spec child) out))
                      (default-p (push name out) (push default out))
                      (optional)
                      (t (push name out) (push (%missing-field node nil name spec) out))))))
          (setf children remaining)
          (let ((tags (mapcar (lambda (c) (cons (%class-rank (node-class c)) (node-tag c)))
                              (node-value node))))
            (%der-check (equal tags (sort (copy-list tags)
                                          (lambda (a b) (or (< (car a) (car b))
                                                            (and (= (car a) (car b))
                                                                 (< (cdr a) (cdr b)))))))
                        (node-start node) "SET elements not in tag order"))))
    (when children
      (let ((*path* (cons (length (node-value node)) *path*)))
        (%mismatch (first children) head "unexpected ~a after the last field"
                   (%describe-node (first children)))))
    (nreverse out)))

(defun %decode (spec node check-tag)
  (let ((spec (%resolve spec)))
    (when check-tag (%check-tag spec node))
    (cond ((eq spec :any) node)
          ((member spec '(:sequence :set)) (%children node spec))
          ((keywordp spec) (%as-type spec node))
          (t
           (ecase (first spec)
             ((:sequence :set) (%decode-fields (first spec) (rest spec) node))
             ((:sequence-of :set-of)
              (loop for child in (%children node spec)
                    for i from 0
                    collect (let ((*path* (cons i *path*)))
                              (%decode (second spec) child t))))
             (:choice
              (let ((alt (find-if (lambda (alt) (%spec-matches-p (second alt) node)) (rest spec))))
                (unless alt
                  (%mismatch node spec "no CHOICE alternative for ~a" (%describe-node node)))
                (list (first alt) (let ((*path* (cons (first alt) *path*)))
                                    (%decode (second alt) node t)))))
             (:explicit
              (let ((children (%children node spec)))
                (unless (= (length children) 1)
                  (%mismatch node spec "EXPLICIT tag holds ~d elements" (length children)))
                (%decode (third spec) (first children) t)))
             (:implicit
              (let ((inner (%resolve (third spec))))
                (when (and (consp inner) (eq (first inner) :choice))
                  (error "IMPLICIT tag on a CHOICE in ~s" spec))
                (%decode inner node nil)))
             (:captured (make-captured (%decode (second spec) node nil) (node-der node)))
             (:named-bits
              (let* ((bs (%as-type :bit-string node))
                     (n (bit-string-length bs)))
                (%der-check (or (zerop n) (= 1 (bit-string-bit bs (1- n)))) (node-start node)
                            "named BIT STRING with trailing zero bits")
                (loop for i from 0 below n
                      when (= 1 (bit-string-bit bs i))
                        collect (or (nth i (rest spec)) i))))
             (:octet-string-containing
              (%decode-inner (second spec) node (%as-type :octet-string node)))
             (:bit-string-containing
              (let ((bs (%as-type :bit-string node)))
                (unless (zerop (bit-string-unused-bits bs))
                  (%mismatch node spec "BIT STRING with unused bits holds no DER"))
                (%decode-inner (second spec) node (bit-string-octets bs)))))))))

(defun %decode-inner (spec node octets)
  ;; Nested DER shares the caller's mode, element count and depth budget.
  (multiple-value-bind (inner next) (%read-tlv (coerce octets 'octets) 0 (length octets) 1)
    (unless (= next (length octets))
      (%fail 'asn1-parse-error (node-start node) "octets after the encapsulated element"))
    (%decode spec inner t)))

(defun node-to-value (type node &key (mode :der))
  "Value of NODE read as TYPE (a name or spec)."
  (%check-mode mode)
  ;; Encapsulated DER (:octet-string-containing ...) counts against this call.
  (let ((*mode* mode) (*path* nil) (*elements* 0))
    (%decode (%normalize-spec type) node t)))

(defun decode-asn1 (type octets &key (start 0) end (mode :der))
  "Decode OCTETS as TYPE (a DEFINE-ASN1-TYPE name or spec).
  (decode-asn1 'asn1-pkix:certificate der)"
  (let ((spec (%normalize-spec type)))
    (%with-decode (v octets start end mode)
      (multiple-value-bind (node next) (%read-tlv v start end 0)
        (when (< next end)
          (%fail 'asn1-parse-error next "~d octets after the element" (- end next)))
        (%decode spec node t)))))

;;; ---------------------------------------------------------------------------
;;; Encode: value → node
;;; ---------------------------------------------------------------------------

(defun %retag (node class tag)
  (%make-node :class class :tag tag :type (node-type node)
              :constructed (or (node-constructed node)
                               (and (member (node-type node) +constructed-types+) t))
              :value (node-value node)))

(defun %encode-fields (head fields value)
  (unless (and (listp value) (evenp (length value)))
    (%encode-fail head value "expected a plist"))
  (loop for key in value by #'cddr
        unless (find key fields :key #'first)
          do (%encode-fail head value "unknown field ~s" key))
  (make-node head
             (loop for (name spec optional default-p default) in fields
                   for v = (getf value name '%absent)
                   when (let ((*encode-path* (cons name *encode-path*)))
                          (cond ((and (eq v '%absent) (not optional) (not default-p))
                                 (%encode-fail spec value "missing field ~(~a~)" name))
                                ((and (not (eq v '%absent))
                                      (not (and default-p (equalp v default))))
                                 (%encode spec v))))
                     collect it)))

(defun %encode (spec value)
  (let ((spec (%resolve spec)))
    (cond ((eq spec :any)
           (cond ((nodep value) value)
                 ((captured-p value) (%encode :any (captured-value value)))
                 (t (%encode-fail spec value "expected a node"))))
          ((member spec '(:sequence :set))
           (unless (and (listp value) (every #'nodep value))
             (%encode-fail spec value "expected a list of nodes"))
           (make-node spec value))
          ((keywordp spec)
           (%primitive-octets spec value)   ; check now, while the path is known
           (make-node spec value))
          (t
           (ecase (first spec)
             ((:sequence :set) (%encode-fields (first spec) (rest spec) value))
             ((:sequence-of :set-of)
              (unless (listp value) (%encode-fail spec value "expected a list"))
              (make-node (if (eq (first spec) :sequence-of) :sequence :set)
                         (loop for v in value
                               for i from 0
                               collect (let ((*encode-path* (cons i *encode-path*)))
                                         (%encode (second spec) v)))))
             (:choice
              (let ((alt (and (consp value) (assoc (first value) (rest spec)))))
                (unless (and alt (= (length value) 2))
                  (%encode-fail spec value "expected (alternative value) with one of ~{~(~a~)~^, ~}"
                                (mapcar #'first (rest spec))))
                (let ((*encode-path* (cons (first alt) *encode-path*)))
                  (%encode (second alt) (second value)))))
             (:explicit
              (make-explicit (second spec) (%encode (third spec) value)
                             :class (getf (cdddr spec) :class)))
             (:implicit
              (%retag (%encode (third spec) value) (getf (cdddr spec) :class) (second spec)))
             (:captured
              (%encode (second spec) (if (captured-p value) (captured-value value) value)))
             (:named-bits
              (let* ((names (rest spec))
                     (indices (mapcar (lambda (n)
                                        (or (and (integerp n) (>= n 0) n)
                                            (and n (position n names))
                                            (%encode-fail spec value "unknown bit ~s" n)))
                                      value))
                     (nbits (if indices (1+ (reduce #'max indices)) 0))
                     (octets (make-array (ceiling nbits 8) :element-type '(unsigned-byte 8)
                                                           :initial-element 0)))
                (dolist (i indices)
                  (setf (ldb (byte 1 (- 7 (mod i 8))) (aref octets (floor i 8))) 1))
                (make-node :bit-string (make-bit-string octets (mod (- nbits) 8)))))
             (:octet-string-containing
              (make-node :octet-string (encode-der (%encode (second spec) value))))
             (:bit-string-containing
              (make-node :bit-string (make-bit-string (encode-der (%encode (second spec) value))))))))))

(defun value-to-node (type value)
  "Node for VALUE as TYPE, ready for ENCODE-DER."
  (let ((*encode-path* nil))
    (%encode (%normalize-spec type) value)))

(defun encode-asn1 (type value)
  "DER octets of VALUE as TYPE (a DEFINE-ASN1-TYPE name or spec)."
  (encode-der (value-to-node type value)))
