;;; rexel-local-stdio-test.el --- Tests for rexel-local-stdio -*- lexical-binding: t; -*-

;;; Commentary:

;; Tests of this machine's server at an npipe: endpoint, on the helpers
;; of rexel-test.el and rexel-stdio-test.el.  rex is replaced by
;; shell scripts that answer as `rex __internal dial-stdio' would.

;;; Code:

(require 'cl-lib)
(require 'ert)
(require 'rexel)
(require 'rexel-test)
(require 'rexel-ssh-test)
(require 'rexel-stdio-test)

(defconst rexel-test--pipe "npipe:////./pipe/rex-S-1"
  "The endpoint of the tests' server.")

(defvar rexel-test--rex-runs nil
  "The arguments of the rex runs of `rexel-test--with-rex', latest first.")

(defmacro rexel-test--with-rex (script &rest body)
  "Run BODY with every rex run replaced by the shell script SCRIPT.
rex is found, its arguments collect in `rexel-test--rex-runs', the
WebSocket key is `rexel-test--stdio-key', and the connections BODY
leaves are deleted after it."
  (declare (indent 1))
  `(let ((rexel-test--rex-runs nil)
         (rexel--ssh-forwards nil)
         (make (symbol-function 'make-process)))
     (unwind-protect
         (cl-letf (((symbol-function 'rexel--program) (lambda () "rexel-test-rex"))
                   ((symbol-function 'websocket-genkey) (lambda () rexel-test--stdio-key))
                   ((symbol-function 'make-process)
                    (lambda (&rest props)
                      (let ((command (plist-get props :command)))
                        (when (equal (car command) "rexel-test-rex")
                          (push (cdr command) rexel-test--rex-runs)
                          (setq props (plist-put props :command
                                                 (list "sh" "-c" ,script)))))
                      (apply make props))))
           ,@body)
       (dolist (process (process-list))
         (when (string-prefix-p "rexel npipe:" (process-name process))
           (delete-process process))))))


;;; Addresses

(ert-deftest rexel-test-local-stdio-endpoints ()
  (pcase-dolist (`(,address ,endpoint)
                 '(("npipe:////./pipe/rex-S-1" "npipe:////./pipe/rex-S-1")
                   ("NPIPE:////./pipe/rex-S-1" "npipe:////./pipe/rex-S-1")
                   ("npipe://./pipe/rex-S-1" "npipe://./pipe/rex-S-1")
                   ("npipe:////./pipe/" nil)
                   ("npipe:rex" nil)
                   ("npipe:////./pipe/rex?x=1" nil)))
    (should (equal endpoint (rexel--local-stdio-normalize address))))
  ;; Only `rex server status' gives one, not `rexel-hosts'.
  (should-not (rexel--normalize-endpoint "npipe:////./pipe/rex-S-1"))
  (should (rexel--local-stdio-endpoint-p "npipe:////./pipe/rex-S-1"))
  (should-not (rexel--local-stdio-endpoint-p "ssh://vm/npipe:////./pipe/rex-S-1"))
  (should-not (rexel--local-stdio-endpoint-p "/run/rex/server.sock"))
  ;; A connection has no endpoint before it is dialled.
  (should-not (rexel--local-stdio-endpoint-p nil)))

(ert-deftest rexel-test-local-stdio-hosts ()
  "A server status reports on a named pipe is this machine's, unprobed."
  (let ((rexel-hosts '(("vm" . "ssh://vm"))))
    ;; As where Emacs has Unix sockets, which keeps the ssh:// host.
    (cl-letf (((symbol-function 'rexel--unix-sockets-p) (lambda () t))
              ((symbol-function 'rexel--socket-live-p)
               (lambda (path) (error "Probed %s" path)))
              ((symbol-function 'rexel--rex-json)
               (lambda (&rest args)
                 (when (equal (car args) "server")
                   `((endpoint . ,rexel-test--pipe))))))
      (should (equal `((nil ,rexel-test--pipe) ("vm" "ssh://vm"))
                     (rexel--hosts))))
    ;; No status, no server on a pipe: the socket is probed as before.
    (cl-letf (((symbol-function 'rexel--unix-sockets-p) (lambda () t))
              ((symbol-function 'rexel--socket-live-p) #'ignore)
              ((symbol-function 'rexel--rex-json) #'ignore))
      (should (equal '(("vm" "ssh://vm")) (rexel--hosts))))))


;;; Connections

(ert-deftest rexel-test-local-stdio-command ()
  (cl-letf (((symbol-function 'rexel--program) (lambda () "c:/Rex/rex.exe")))
    (should (equal `("c:/Rex/rex.exe" "__internal" "dial-stdio" "--autostart=false"
                     "-S" ,rexel-test--pipe)
                   (rexel--local-stdio-command rexel-test--pipe))))
  (cl-letf (((symbol-function 'rexel--program) #'ignore))
    (should-error (rexel--local-stdio-command rexel-test--pipe))))

(ert-deftest rexel-test-local-stdio-failures ()
  "What rex writes when a connection fails says why."
  (pcase-dolist (`(,status ,text ,failure)
                 '((1 "Error: no Rex server is running at \\\\.\\pipe\\rex-S-1, and autostart is disabled\r\n"
                    "no Rex server is running")
                   (1 "Error: access denied\n" "access denied")
                   (2 "" "rex exited with status 2")))
    (should (equal failure (rexel--local-stdio-failure status text)))))

(ert-deftest rexel-test-local-stdio-ws-open ()
  "A WebSocket runs over rex's standard streams."
  (rexel-test--with-rex rexel-test--dial-stdio-script
    (let (opened messages)
      (let* ((ws (rexel--ws-open rexel-test--pipe "/api/control" "rex.control.v1"
                                 (lambda (_ws) (setq opened t))
                                 (lambda (_ws frame)
                                   (push (websocket-frame-text frame) messages))
                                 #'ignore))
             (process (websocket-conn ws)))
        (should (equal `("__internal" "dial-stdio" "--autostart=false" "-S" ,rexel-test--pipe)
                       (car rexel-test--rex-runs)))
        (should (equal "ws://rex/api/control" (websocket-url ws)))
        (should (rexel--stdio-process-p process))
        (should (rexel-test--until (lambda () messages)))
        (should opened)
        (should (equal '("hello") messages))
        (should (websocket-openp ws))
        ;; No ssh forward is made for it.
        (should-not rexel--ssh-forwards)
        (let ((stderr (process-get process :stdio-stderr)))
          (delete-process process)
          (should (rexel-test--until (lambda () (not (process-live-p stderr))))))))))

(ert-deftest rexel-test-local-stdio-dial-failure ()
  "A connection that rex ends before the WebSocket opens tells why."
  (let ((rexel--conns nil)
        shown)
    (rexel-test--with-rex
        (concat "echo 'Error: no Rex server is running at x, and autostart is disabled' >&2; "
                "exit 1")
      (cl-letf (((symbol-function 'message)
                 (lambda (format &rest args)
                   (when format (push (apply #'format-message format args) shown)))))
        (rexel--connect (list nil rexel-test--pipe) #'ignore)
        (should (rexel-test--until
                 (lambda ()
                   (member (format "rexel: cannot reach %s: no Rex server is running"
                                   rexel-test--pipe)
                           shown))))
        (should-not rexel--conns)))))

(ert-deftest rexel-test-local-stdio-dial-timeout ()
  "A connection that does not open in time says so, with rex's last line."
  (let ((rexel--connect-timeout 1)
        (rexel--conns nil)
        shown)
    (rexel-test--with-rex "echo 'waiting for the pipe' >&2; sleep 30"
      (cl-letf (((symbol-function 'message)
                 (lambda (format &rest args)
                   (when format (push (apply #'format-message format args) shown)))))
        (rexel--connect (list nil rexel-test--pipe) #'ignore)
        (should (rexel-test--until
                 (lambda () (cl-some (lambda (m) (string-prefix-p "rexel: cannot reach" m))
                                     shown))))
        (should (member (format "rexel: cannot reach %s: the server did not answer: waiting for the pipe"
                                rexel-test--pipe)
                        shown))))))

(ert-deftest rexel-test-local-stdio-leave-servers ()
  "An exiting Emacs waits for rex to pass a connection's close frame."
  (let* ((rexel--exit-timeout 0.2)
         (process (make-pipe-process :name "rexel-test-local-stdio" :noquery t))
         (ws (websocket-inner-create :conn process :url "ws://rex/api/control"
                                     :accept-string "x"))
         (conn (rexel--make-conn :ws ws :endpoints (list rexel-test--pipe)))
         (rexel--conns (list conn))
         waited)
    (unwind-protect
        (progn
          (setf (websocket-ready-state ws) 'open)
          (process-put process :stdio t)
          (cl-letf (((symbol-function 'process-send-string) #'ignore)
                    ((symbol-function 'accept-process-output)
                     (lambda (&rest _) (setq waited t) (sleep-for 0.05))))
            (rexel--leave-servers))
          (should waited))
      (delete-process process))))

(provide 'rexel-local-stdio-test)
;;; rexel-local-stdio-test.el ends here
