(in-package #:asn1-protocol/tests)

;;; Cross-check with Python asn1crypto / PyCA cryptography
;;; (tests/fixtures/gen-fixtures.py): same tree, same fields, same bytes.

(defun gold-form (node)
  "NODE in the gold.sexp shape: (class tag constructed value)."
  (list (node-class node) (node-tag node) (node-constructed-p node)
        (if (node-constructed-p node)
            (mapcar #'gold-form (node-children node))
            (let ((v (node-value node)))
              (case (node-type node)
                (:boolean (if v :true :false))
                (:bit-string (list :bits (bit-string-unused-bits v) (to-hex (bit-string-octets v))))
                (:octet-string (to-hex v))
                (:null :null)
                ((nil) (list :raw (to-hex v)))
                (t v))))))

(defparameter *gold* (read-forms "gold.sexp"))
(defparameter *x509-gold* (read-forms "x509-gold.sexp"))

(defun fixture-octets (name)
  "Octets of fixture NAME; \"roots.der#i\" is the i-th certificate in roots.der."
  (let ((hash (position #\# name)))
    (if hash
        (node-der (nth (parse-integer name :start (1+ hash))
                       (decode-all (read-octets (subseq name 0 hash)))))
        (read-octets name))))

(deftest-parametrize generic-tree-gold
    ((entry) :rows (mapcar #'list (read-forms "gold.sexp")))
  (destructuring-bind (&key file der tree) entry
    (let* ((octets (read-octets file))
           (node (decode-der octets)))
      (ok der (format nil "~a is DER" file))
      (ok (equal (gold-form node) tree) (format nil "~a: tree" file))
      (ok (equalp (encode-der node) octets) (format nil "~a: byte-identical DER" file)))))

;;; Schema views of the fixtures, matched against the asn1crypto fields.

(defun rdns (name)
  (destructuring-bind (choice rdns) name
    (assert (eq choice :rdn-sequence))
    (mapcar (lambda (rdn)
              (mapcar (lambda (atv) (list (getf atv :type) (node-value (getf atv :value))))
                      rdn))
            rdns)))

(defun alg (algorithm-identifier) (getf algorithm-identifier :algorithm))

(defun certificate-summary (der)
  (let* ((cert (decode-asn1 'asn1-pkix:certificate der))
         (captured (getf cert :tbs-certificate))
         (tbs (captured-value captured))
         (validity (getf tbs :validity)))
    (list :kind :certificate
          :version (getf tbs :version)
          :serial (getf tbs :serial-number)
          :signature-algorithm (alg (getf cert :signature-algorithm))
          :issuer (rdns (getf tbs :issuer))
          :subject (rdns (getf tbs :subject))
          :not-before (second (getf validity :not-before))
          :not-after (second (getf validity :not-after))
          :spki-algorithm (alg (getf (getf tbs :subject-public-key-info) :algorithm))
          :extensions (mapcar (lambda (e) (list (getf e :extn-id) (getf e :critical)))
                              (getf tbs :extensions))
          :tbs (let ((start (search (captured-der captured) der)))
                 (list start (+ start (length (captured-der captured)))))
          :signature-length (length (bit-string-octets (getf cert :signature-value))))))

(defun summary (kind der)
  (ecase kind
    (:certificate (values (certificate-summary der) 'asn1-pkix:certificate))
    (:pkcs8
     (let ((k (decode-asn1 'asn1-pkix:private-key-info der)))
       (values (list :kind :pkcs8 :version (getf k :version)
                     :algorithm (alg (getf k :private-key-algorithm))
                     :private-key-length (length (getf k :private-key)))
               'asn1-pkix:private-key-info)))
    (:encrypted-pkcs8
     (let ((k (decode-asn1 'asn1-pkix:encrypted-private-key-info der)))
       (values (list :kind :encrypted-pkcs8 :algorithm (alg (getf k :encryption-algorithm))
                     :encrypted-length (length (getf k :encrypted-data)))
               'asn1-pkix:encrypted-private-key-info)))
    (:spki
     (let ((k (decode-asn1 'asn1-pkix:subject-public-key-info der)))
       (values (list :kind :spki :algorithm (alg (getf k :algorithm))
                     :public-key-length (length (bit-string-octets (getf k :subject-public-key))))
               'asn1-pkix:subject-public-key-info)))
    (:csr
     (let* ((r (decode-asn1 'asn1-pkix:certification-request der))
            (info (captured-value (getf r :certification-request-info))))
       (values (list :kind :csr :version (getf info :version)
                     :subject (rdns (getf info :subject))
                     :spki-algorithm (alg (getf (getf info :subject-pk-info) :algorithm))
                     :attributes (mapcar (lambda (a) (getf a :type)) (getf info :attributes)))
               'asn1-pkix:certification-request)))
    (:pkcs12
     (let ((p (decode-asn1 'asn1-pkix:pfx der)))
       (values (list :kind :pkcs12 :version (getf p :version)
                     :auth-safe-content-type (getf (getf p :auth-safe) :content-type)
                     :has-mac (and (getf p :mac-data) t))
               'asn1-pkix:pfx)))))

(deftest-parametrize schema-gold
    ((name expected) :rows (read-forms "x509-gold.sexp"))
  (let ((der (fixture-octets name)))
    (multiple-value-bind (got type) (summary (getf expected :kind) der)
      (ok (equal got expected) (format nil "~a: fields" name))
      (ok (equalp (encode-asn1 type (decode-asn1 type der)) der)
          (format nil "~a: schema round trip is byte-identical" name)))))

(deftest roots-generic-round-trip
  (let* ((octets (read-octets "roots.der"))
         (nodes (decode-all octets)))
    (ok (= (length nodes) (count-if (lambda (e) (search "roots.der#" (first e))) *x509-gold*)))
    (ok (equalp (apply #'concatenate '(vector (unsigned-byte 8)) (mapcar #'encode-der nodes)) octets)
        "every Mozilla root re-encodes byte for byte")))


;;; Extension values of ec-leaf.der / rsa-ca.der (inputs from gen-fixtures.py).

(defun extension-value (cert-der oid-name type)
  (let* ((tbs (captured-value (getf (decode-asn1 'asn1-pkix:certificate cert-der) :tbs-certificate)))
         (ext (find (oid-from-name oid-name) (getf tbs :extensions)
                    :key (lambda (e) (getf e :extn-id)) :test #'string=)))
    (and ext (decode-asn1 type (getf ext :extn-value)))))

(deftest x509-extensions
  (let ((leaf (read-octets "ec-leaf.der"))
        (ca (read-octets "rsa-ca.der")))
    (ok (equalp (extension-value leaf :subject-alt-name 'asn1-pkix:general-names)
                (list '(:dns-name "leaf.example") '(:dns-name "*.leaf.example")
                      (list :ip-address (hex "c0000207"))
                      (list :ip-address (hex "20010db8000000000000000000000001"))
                      '(:rfc822-name "ops@leaf.example")
                      '(:uniform-resource-identifier "https://leaf.example/"))))
    (ok (equal (mapcar #'oid-name (extension-value leaf :extended-key-usage
                                                   'asn1-pkix:extended-key-usage))
               '(:server-auth :client-auth)))
    (ok (equal (extension-value leaf :basic-constraints 'asn1-pkix:basic-constraints)
               '(:ca nil)))
    (ok (equal (extension-value ca :basic-constraints 'asn1-pkix:basic-constraints)
               '(:ca t :path-len-constraint 1)))
    (ok (equal (extension-value ca :key-usage 'asn1-pkix:key-usage)
               '(:digital-signature :key-cert-sign :crl-sign)))
    (ok (equalp (getf (extension-value leaf :authority-key-identifier
                                       'asn1-pkix:authority-key-identifier)
                      :key-identifier)
                (extension-value ca :subject-key-identifier 'asn1-pkix:subject-key-identifier)))))

(deftest pkcs12-structure
  (let* ((pfx (decode-asn1 'asn1-pkix:pfx (read-octets "bundle.p12")))
         (auth (getf pfx :auth-safe))
         (safe (decode-asn1 'asn1-pkix:authenticated-safe (node-value (getf auth :content))))
         (types (mapcar (lambda (ci) (oid-name (getf ci :content-type))) safe)))
    (ok (eq (oid-name (getf auth :content-type)) :data))
    (ok (equal (sort (copy-list types) #'string<) '(:data :encrypted-data)))
    (let* ((data (find "1.2.840.113549.1.7.1" safe :key (lambda (ci) (getf ci :content-type))
                                                   :test #'string=))
           (bags (decode-asn1 'asn1-pkix:safe-contents (node-value (getf data :content))))
           (encrypted (find "1.2.840.113549.1.7.6" safe :key (lambda (ci) (getf ci :content-type))
                                                        :test #'string=)))
      (ok (equal (mapcar (lambda (b) (oid-name (getf b :bag-id))) bags) '(:pkcs8-shrouded-key-bag)))
      (ok (eq (oid-name (alg (getf (node-to-value 'asn1-pkix:encrypted-private-key-info
                                                  (getf (first bags) :bag-value))
                                   :encryption-algorithm)))
              :pbes2))
      (let ((ed (node-to-value 'asn1-pkix:encrypted-data (getf encrypted :content))))
        (ok (eq (oid-name (alg (getf (getf ed :encrypted-content-info)
                                     :content-encryption-algorithm)))
                :pbes2))))
    (ok (eq (oid-name (alg (getf (getf (getf pfx :mac-data) :mac) :digest-algorithm))) :sha256))))

;;; Post-quantum OIDs against `openssl list` (OpenSSL 3.5+).

(defun normalize-oid-label (string)
  (let ((s (string-downcase string)))
    (dolist (prefix '("id-alg-" "id-") s)
      (when (and (> (length s) (length prefix)) (string= prefix s :end2 (length prefix)))
        (return (subseq s (length prefix)))))))

(deftest-parametrize pq-oids-gold
    ((entry) :rows (mapcar #'list (read-forms "oids-gold.sexp")))
  (destructuring-bind (oid &rest labels) entry
    (let ((name (oid-name oid)))
      (ok name (format nil "~a registered" oid))
      (ok (member (string-downcase (symbol-name name)) labels
                  :key #'normalize-oid-label :test #'string=)
          (format nil "~a: ~s matches ~s" oid name labels))
      (ok (string= (oid-from-name name) oid)))))
