(defpackage #:asn1-protocol/tests
  (:use #:cl #:rove #:asn1-protocol))
(in-package #:asn1-protocol/tests)

(defparameter *fixtures*
  (asdf:system-relative-pathname "asn1-protocol" "tests/fixtures/"))

(defun fixture (name)
  (merge-pathnames name *fixtures*))

(defun read-octets (name)
  (with-open-file (in (fixture name) :element-type '(unsigned-byte 8))
    (let ((v (make-array (file-length in) :element-type '(unsigned-byte 8))))
      (read-sequence v in)
      v)))

(defun read-forms (name)
  "Forms of a gold file, read with *READ-EVAL* off."
  (with-open-file (in (fixture name) :external-format :utf-8)
    (let ((*read-eval* nil) (*package* (find-package '#:asn1-protocol/tests)))
      (loop for form = (read in nil in)
            until (eq form in)
            collect form))))

(defun hex (string)
  "Octets from hex, spaces ignored."
  (let ((s (remove #\Space string)))
    (let ((v (make-array (/ (length s) 2) :element-type '(unsigned-byte 8))))
      (dotimes (i (length v) v)
        (setf (aref v i) (parse-integer s :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16))))))

(defun to-hex (octets)
  (format nil "~(~{~2,'0x~}~)" (coerce octets 'list)))

(defmacro signals-type (form type)
  "True when FORM signals a condition of TYPE (checked with TYPEP, so the
caller sees the exact class)."
  `(handler-case (progn ,form nil)
     (error (c) (typep c ,type))))
