;;; rexel-ssh-http-test.el --- Tests for rexel-ssh-http -*- lexical-binding: t; -*-

;;; Commentary:

;; Tests of the servers reached through ssh tunnels, on the helpers of
;; rexel-test.el.  ssh is replaced by shell scripts that answer as it
;; would, and a test listens on the tunnel's port itself, as ssh does
;; once it has logged in.  None needs a Unix socket.

;;; Code:

(require 'cl-lib)
(require 'ert)
(require 'rexel)
(require 'rexel-test)

(defvar rexel-test--ssh-http-runs nil
  "The arguments of each ssh run, newest first.")

(defmacro rexel-test--with-ssh-http (answer &rest body)
  "Run BODY with every ssh run replaced by a shell script.
ANSWER is called with the arguments of the run and returns the script.
The arguments collect in `rexel-test--ssh-http-runs'.  BODY has tunnels
of its own, and its listeners are closed after it."
  (declare (indent 1))
  `(let ((rexel--ssh-http-tunnels nil)
         (rexel-test--ssh-http-runs nil)
         (make (symbol-function 'make-process)))
     (unwind-protect
         (cl-letf (((symbol-function 'make-process)
                    (lambda (&rest props)
                      (let ((command (plist-get props :command)))
                        (when (equal (car command) "ssh")
                          (push (cdr command) rexel-test--ssh-http-runs)
                          (setq props (plist-put props :command
                                                 (list "sh" "-c" (funcall ,answer (cdr command)))))))
                      (apply make props))))
           ,@body)
       (dolist (process (process-list))
         (when (string-prefix-p "rexel-test-tunnel" (process-name process))
           (delete-process process)))
       (rexel--ssh-http-close-all))))

(defun rexel-test--ssh-http-until (predicate)
  "Wait up to five seconds for PREDICATE to return non-nil, and return that."
  (let ((end (+ (float-time) 5))
        value)
    (while (and (not (setq value (funcall predicate))) (< (float-time) end))
      (accept-process-output nil 0.02))
    value))

(defun rexel-test--ssh-http-port ()
  "Return the local port of the latest ssh run's tunnel."
  (let ((forward (cadr (member "-L" (car rexel-test--ssh-http-runs)))))
    (string-to-number (cadr (split-string forward ":")))))

(defun rexel-test--ssh-http-listen (&optional log)
  "Listen on the latest tunnel's port, as ssh does, and return its port.
LOG is called with each connection; without it, they are closed."
  (let ((port (rexel-test--ssh-http-port)))
    (make-network-process :name "rexel-test-tunnel" :server t
                          :host "127.0.0.1" :service port :noquery t
                          :log (lambda (_server client _message)
                                 (if log
                                     (funcall log client)
                                   (delete-process client))))
    port))

(ert-deftest rexel-test-ssh-http-endpoints ()
  "An ssh+http:// address names its listener's port, Rex's by default."
  (pcase-dolist (`(,address ,endpoint)
                 '(("ssh+http://winbox" "ssh+http://winbox/7297")
                   ("ssh+http://winbox/" "ssh+http://winbox/7297")
                   ("SSH+HTTP://me@winbox:2222/8000" "ssh+http://me@winbox:2222/8000")
                   ("ssh+http://winbox/rex" nil)
                   ("ssh+http://winbox/8000?x" nil)))
    (should (equal endpoint (rexel--normalize-endpoint address))))
  (should (equal '("ssh+http://winbox/7297") (rexel--endpoints '("ssh+http://winbox"))))
  (should (equal '("ssh://me@winbox:2222" . 8000)
                 (rexel--ssh-http-split "ssh+http://me@winbox:2222/8000"))))

(ert-deftest rexel-test-ssh-http-tunnel ()
  "ssh tunnels a port of 127.0.0.1 to the listener; it is ready once it listens."
  (rexel-test--with-ssh-http (lambda (_args) "sleep 30")
    (let ((endpoint "ssh+http://me@winbox:2222/7297")
          told)
      (rexel--ssh-http-open endpoint (lambda (failure) (push (list failure) told)))
      (let ((args (car rexel-test--ssh-http-runs)))
        (should (string-match-p "\\`127\\.0\\.0\\.1:[0-9]+:127\\.0\\.0\\.1:7297\\'"
                                (cadr (member "-L" args))))
        (should (equal '("ssh://me@winbox:2222") (cdr (member "--" args))))
        (should (member "-N" args))
        (should (member "BatchMode=yes" args)))
      (should-not (rexel--ssh-http-local endpoint))
      ;; A second dial waits for the same ssh.
      (rexel--ssh-http-open endpoint (lambda (failure) (push (list failure) told)))
      (should (= 1 (length rexel-test--ssh-http-runs)))
      (let ((port (rexel-test--ssh-http-listen)))
        (should (rexel-test--ssh-http-until (lambda () (= 2 (length told)))))
        (should (equal '((nil) (nil)) told))
        (should (equal (format "http://127.0.0.1:%d" port) (rexel--via-ssh-local endpoint))))
      (rexel--ssh-http-open endpoint (lambda (failure) (push (list failure) told)))
      (should (rexel-test--ssh-http-until (lambda () (= 3 (length told)))))
      (should (= 1 (length rexel-test--ssh-http-runs)))
      ;; ssh ending forgets the tunnel.
      (delete-process (rexel--ssh-http-process (rexel--ssh-http-get endpoint)))
      (should (rexel-test--ssh-http-until (lambda () (null rexel--ssh-http-tunnels))))
      (should-not (rexel--ssh-http-local endpoint)))))

(ert-deftest rexel-test-ssh-http-fails ()
  "ssh's last line says why it does not tunnel."
  (pcase-dolist (`(,script ,failure)
                 '(("echo 'Warning: x' >&2; echo 'ssh: Could not resolve hostname winbox' >&2; exit 255"
                    "ssh: Could not resolve hostname winbox")
                   ("printf 'ssh: no newline' >&2; exit 255" "ssh: no newline")
                   ("exit 255" "ssh to winbox exited with status 255")))
    (rexel-test--with-ssh-http (lambda (_args) script)
      (let (told)
        (rexel--ssh-http-open "ssh+http://winbox/7297"
                              (lambda (failure) (setq told (list failure))))
        (should (rexel-test--ssh-http-until (lambda () told)))
        (should (equal (list failure) told))
        (should-not rexel--ssh-http-tunnels)))))

(ert-deftest rexel-test-ssh-http-cannot-listen ()
  "ssh failing to listen on the port fails the tunnel at once, with its words."
  (rexel-test--with-ssh-http
      (lambda (args)
        (let ((port (cadr (split-string (cadr (member "-L" args)) ":"))))
          (format "echo 'bind [127.0.0.1]:%s: Address already in use' >&2; sleep 30"
                  port)))
    (let ((start (float-time))
          told)
      (rexel--ssh-http-open "ssh+http://winbox/7297"
                            (lambda (failure) (setq told (list failure))))
      (should (rexel-test--ssh-http-until (lambda () told)))
      (should (< (- (float-time) start) 5))
      (should (string-prefix-p "bind [127.0.0.1]:" (car told)))
      (should-not rexel--ssh-http-tunnels))))

(ert-deftest rexel-test-ssh-http-timeout ()
  "ssh that does not listen in time is stopped."
  (let ((rexel--ssh-timeout 0.2))
    (rexel-test--with-ssh-http (lambda (_args) "sleep 30")
      (let (told)
        (rexel--ssh-http-open "ssh+http://winbox/7297"
                              (lambda (failure) (setq told (list failure))))
        (let ((process (rexel--ssh-http-process (rexel--ssh-http-get "ssh+http://winbox/7297"))))
          (should (rexel-test--ssh-http-until (lambda () told)))
          (should (equal '("ssh to winbox timed out") told))
          (should-not (process-live-p process))
          (should-not rexel--ssh-http-tunnels))))))

(ert-deftest rexel-test-ssh-http-ws-open-dials-the-tunnel ()
  "A WebSocket to an ssh+http:// endpoint goes to the tunnel's port, marked as its."
  (rexel-test--with-ssh-http (lambda (_args) "sleep 30")
    (let ((endpoint "ssh+http://winbox/7297")
          clients ws)
      (unwind-protect
          (progn
            (should-error (rexel--ws-open endpoint "/api/control" "p"
                                          #'ignore #'ignore #'ignore))
            (rexel--ssh-http-open endpoint #'ignore)
            (rexel-test--ssh-http-listen (lambda (client) (push client clients)))
            (should (rexel-test--ssh-http-until (lambda () (rexel--ssh-http-local endpoint))))
            (setq clients nil)
            (setq ws (rexel--ws-open endpoint "/api/control" "p"
                                     #'ignore #'ignore #'ignore))
            (should (rexel-test--ssh-http-until (lambda () clients)))
            (should (eq (rexel--ssh-http-get endpoint)
                        (process-get (websocket-conn ws) :ssh-http)))
            ;; A connection gone silent stops the tunnel it went through.
            (rexel--via-ssh-stale (websocket-conn ws))
            (should-not rexel--ssh-http-tunnels))
        (when ws
          (delete-process (websocket-conn ws)))
        (mapc #'delete-process clients)))))

(ert-deftest rexel-test-ssh-http-stop ()
  "A tunnel no connection uses is stopped with the other forwards."
  (rexel-test--with-ssh-http (lambda (_args) "sleep 30")
    (let ((endpoint "ssh+http://winbox/7297")
          (rexel--conns nil)
          told)
      (rexel--ssh-http-open endpoint (lambda (failure) (setq told (list failure))))
      (rexel--stop-ssh (list endpoint))
      (should-not rexel--ssh-http-tunnels)
      (should (rexel-test--ssh-http-until (lambda () told)))
      (should (equal '("the ssh tunnel was stopped") told)))))

(provide 'rexel-ssh-http-test)
;;; rexel-ssh-http-test.el ends here
