(defsystem "asn1-protocol"
  :version "0.1.1"
  :description "ASN.1 DER/BER decode + encode for cl-stack: value model, schema DSL, OID registry, strict limits"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("encoding-protocol")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "conditions")
               (:file "node")
               (:file "oid")
               (:file "decode")
               (:file "encode")
               (:file "schema")
               (:file "pkix"))
  :in-order-to ((test-op (test-op "asn1-protocol/tests"))))

(defsystem "asn1-protocol/tests"
  :depends-on ("asn1-protocol" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2") "rove/property")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "codec-test")
               (:file "schema-test")
               (:file "gold-test")
               (:file "fuzz-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
