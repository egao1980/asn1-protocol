(defsystem "asn1-protocol"
  :version "0.0.1"
  :description "ASN.1 DER/BER decode + encode for cl-stack: value model, schema DSL, OID registry, strict limits"
  :author "egao1980"
  :license "MIT"
  :depends-on ()
  :serial t
  :pathname "src"
  :components ((:file "package"))
  :in-order-to ((test-op (test-op "asn1-protocol/tests"))))

(defsystem "asn1-protocol/tests"
  :depends-on ("asn1-protocol" "rove")
  :pathname "tests"
  :serial t
  :components ((:file "package"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
