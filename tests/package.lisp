(defpackage #:asn1-protocol/tests
  (:use #:cl #:rove))
(in-package #:asn1-protocol/tests)

(deftest skeleton
  (ok (find-package '#:asn1-protocol)))
